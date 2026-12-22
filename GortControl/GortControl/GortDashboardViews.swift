//
//  GortDashboardViews.swift
//  GortControl
//
//  Primary detail views for GortControl, blending the OEM Dashboard's
//  purpose-built clarity (Status + interactive B810i bezel, Capacity/Usage split,
//  Volumes, Events, and Tools & Settings) with native macOS SwiftUI polish:
//  - OverviewDashboardView (Status): Health banner, segmented Inspector
//    (System Info / Drive Bay / Performance) alongside the 1x8 B810i bezel,
//    and recent device events preview.
//  - CapacityDashboardView (Capacity): Original Dashboard-style Capacity | Usage
//    toggle — donut chart with alert markers + BeyondRAID stacked bar breakdown.
//  - VolumesListView: Thin-provisioned iSCSI LUN management with safe async sheets.
//  - NetworkAndSettingsView: Native grouped Form for Tools & Power, Device Identity,
//    Protection Policy, iSCSI Portals, and Menu-Bar Login Item.
//  - EventLogSectionView: Native macOS Table for Device Log + App Safety Log + export.
//

import SwiftUI
import AppKit
import ServiceManagement
import UniformTypeIdentifiers
import GortKit

// MARK: - Sidebar Navigation Sections

enum SidebarSection: String, CaseIterable, Identifiable {
    case overview = "Status"
    case capacity = "Capacity"
    case volumes = "Volumes"
    case activity = "Events"
    case network = "Settings & Tools"

    var id: String { rawValue }

    var icon: String {
        switch self {
        case .overview: return "server.rack"
        case .capacity: return "chart.pie.fill"
        case .volumes: return "externaldrive.connected.to.line.below.fill"
        case .activity: return "list.bullet.rectangle"
        case .network: return "slider.horizontal.3"
        }
    }
}

// MARK: - Status / Overview Section

struct OverviewDashboardView: View {
    let snapshot: GortSnapshot
    let store: GortMonitorStore
    var onOpenLog: () -> Void = {}
    var onOpenCapacity: () -> Void = {}

    enum InspectorTab: String, CaseIterable, Identifiable {
        case system = "System Info"
        case bay = "Drive Bay"
        case performance = "Performance"
        var id: String { rawValue }
    }

    @State private var selectedBayID: Int?
    @State private var inspectorTab: InspectorTab = .system

    /// Automatically focuses the first bay reporting an alert/rebuild when none is picked.
    private var defaultBayID: Int {
        snapshot.bays.first(where: {
            $0.led == .redFlash || $0.led == .red || $0.led == .yellow || $0.led == .yellowGreenFlash
        })?.id ?? 0
    }

    private var activeBay: ESADriveBay? {
        let targetID = selectedBayID ?? defaultBayID
        return snapshot.bays.first(where: { $0.id == targetID }) ?? snapshot.bays.first
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HealthBannerCard(snapshot: snapshot, store: store)

                // Hero 2-column Status Workspace (OEM Dashboard Status inspired):
                // Left: Focused System / Bay / Performance inspector
                // Right: Authentic 1x8 B810i bezel + quick capacity strip
                HStack(alignment: .top, spacing: 16) {
                    VStack(alignment: .leading, spacing: 14) {
                        Picker("Inspector", selection: $inspectorTab) {
                            ForEach(InspectorTab.allCases) { tab in
                                Text(tab.rawValue).tag(tab)
                            }
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()

                        switch inspectorTab {
                        case .system:
                            SystemInfoInspectorCard(snapshot: snapshot)
                        case .bay:
                            if let bay = activeBay {
                                BayInspectorCard(bay: bay, store: store)
                            }
                        case .performance:
                            PerformanceInspectorCard(snapshot: snapshot)
                        }
                    }
                    .frame(minWidth: 270, idealWidth: 295, maxWidth: 330)

                    VStack(alignment: .leading, spacing: 12) {
                        B810iChassisCard(
                            snapshot: snapshot,
                            selectedBayID: Binding(
                                get: { selectedBayID ?? defaultBayID },
                                set: { newID in
                                    selectedBayID = newID
                                    withAnimation(.snappy(duration: 0.18)) {
                                        inspectorTab = .bay
                                    }
                                }
                            )
                        )
                        .gortCard(padding: 16)

                        QuickCapacityStripCard(snapshot: snapshot, onOpenCapacity: onOpenCapacity)
                    }
                    .frame(maxWidth: .infinity)
                }

                LiveEventLogCard(store: store, onOpenLog: onOpenLog)
            }
            .frame(maxWidth: 1120, alignment: .leading)
            .frame(maxWidth: .infinity)
            .padding(22)
        }
    }
}

// MARK: - Health Status Banner

struct HealthBannerCard: View {
    let snapshot: GortSnapshot
    let store: GortMonitorStore

    @State private var isIdentifying = false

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
                        .contentTransition(.numericText())
                }
            }

            Button {
                guard !isIdentifying else { return }
                isIdentifying = true
                Task {
                    await store.identifyArray()
                    isIdentifying = false
                }
            } label: {
                if isIdentifying {
                    Label("Blinking…", systemImage: "light.beacon.max")
                } else {
                    Label("Blink LEDs", systemImage: "light.beacon.max")
                }
            }
            .controlSize(.regular)
            .disabled(store.isReadOnlyLocked || isIdentifying)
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

// MARK: - Status Left-Column Inspector Cards

private struct SystemInfoInspectorCard: View {
    let snapshot: GortSnapshot

    private var healthColor: Color {
        switch snapshot.status.severity {
        case .healthy: return .green
        case .rebuilding: return .yellow
        case .warning: return .orange
        case .critical: return .red
        @unknown default: return .secondary
        }
    }

    private var activePortalCount: Int {
        snapshot.networkInterfaces.filter { $0.ipAddress != "0.0.0.0" && !$0.ipAddress.isEmpty }.count
    }

    private func uptimeString(_ seconds: UInt32) -> String {
        let d = seconds / 86_400
        let h = (seconds % 86_400) / 3_600
        let m = (seconds % 3_600) / 60
        if d > 0 { return "\(d)d \(h)h \(m)m" }
        if h > 0 { return "\(h)h \(m)m" }
        return "\(m)m \(seconds % 60)s"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("System Information", systemImage: "info.circle.fill")
                    .font(.headline)
                Spacer()
            }

            Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 10) {
                InspectorRow(key: "Name", value: snapshot.settings.name)
                InspectorRow(key: "Serial Number", value: snapshot.serialNumber, monospaced: true)

                GridRow {
                    Text("Health")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(snapshot.status.overallLED.rawValue)
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(healthColor.opacity(0.14), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                .strokeBorder(healthColor.opacity(0.45), lineWidth: 1)
                        )
                        .foregroundStyle(healthColor)
                }

                InspectorRow(key: "Firmware", value: snapshot.firmware.displayVersion, monospaced: true)
                if let info = snapshot.systemInfo {
                    InspectorRow(key: "Uptime", value: uptimeString(info.uptimeSeconds), monospaced: true)
                    InspectorRow(key: "Controller Temp", value: "\(info.temperatureCelsius) °C", monospaced: true)
                }
                InspectorRow(
                    key: "Protection",
                    value: snapshot.options2.dualDiskRedundancy ? "Dual-Disk Redundancy" : "Single-Disk Redundancy"
                )
                InspectorRow(
                    key: "Active Interface",
                    value: activePortalCount > 0 ? "iSCSI (\(activePortalCount) portal\(activePortalCount == 1 ? "" : "s"))" : "iSCSI"
                )
            }

            Divider()

            Text("Click any drive bay on the B810i bezel to inspect that drive's model, capacity, and temperature.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .gortCard(padding: 16)
    }
}

private struct PerformanceInspectorCard: View {
    let snapshot: GortSnapshot

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("Controller & I/O Performance", systemImage: "gauge.with.dots.needle.67percent")
                .font(.headline)

            if let perf = snapshot.systemPerformance {
                Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 10) {
                    InspectorRow(key: "Total IOPS", value: "\(perf.iops) ops/s", monospaced: true)
                    InspectorRow(key: "Read Throughput", value: "\(perf.readThroughput) KB/s", monospaced: true)
                    InspectorRow(key: "Write Throughput", value: "\(perf.writeThroughput) KB/s", monospaced: true)
                    InspectorRow(key: "SSD Tier IOPS", value: "\(perf.tierIops) ops/s", monospaced: true)
                }
                .contentTransition(.numericText())

                Divider()

                Text("Live firmware I/O counters sampled on each refresh. Tier IOPS tracks SSD acceleration cache hits.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ContentUnavailableView(
                    "Telemetry Unavailable",
                    systemImage: "gauge.with.dots.needle.0percent",
                    description: Text("This device or firmware version did not return live I/O performance counters.")
                )
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .gortCard(padding: 16)
    }
}

// MARK: - Quick Capacity Strip (Links Overview -> Capacity)

private struct QuickCapacityStripCard: View {
    let snapshot: GortSnapshot
    var onOpenCapacity: () -> Void = {}

    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 8) {
                Label("Protected Pool", systemImage: "chart.pie.fill")
                    .font(.subheadline.weight(.semibold))
                    .fixedSize()
                Spacer(minLength: 8)
                Button("Capacity & Usage…", action: onOpenCapacity)
                    .controlSize(.small)
                    .fixedSize()
            }

            CapacityBar(
                fraction: snapshot.capacity.usedFraction,
                tint: snapshot.capacity.usedFraction >= Double(snapshot.options.redThresholdPercent) / 100.0
                    ? .red
                    : (snapshot.capacity.usedFraction >= Double(snapshot.options.yellowThresholdPercent) / 100.0
                       ? .orange
                       : GortPalette.capacityBlue)
            )
            .animation(.snappy(duration: 0.35), value: snapshot.capacity.usedFraction)

            HStack {
                Text("\(GortFormat.binary(snapshot.capacity.usedProtected)) used")
                    .font(.caption.monospacedDigit().weight(.medium))
                Spacer(minLength: 8)
                Text("\(GortFormat.binary(snapshot.capacity.freeProtected)) free · \(GortFormat.binary(snapshot.capacity.totalProtected)) total")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            .contentTransition(.numericText())
        }
        .gortCard(padding: 14)
    }
}

// MARK: - Dedicated Capacity Section (Capacity | Usage Toggle, Matching OEM Dashboard)

struct CapacityDashboardView: View {
    let snapshot: GortSnapshot
    let store: GortMonitorStore

    enum DisplayMode: String, CaseIterable, Identifiable {
        case capacity = "Capacity"
        case usage = "Usage"
        var id: String { rawValue }
    }

    @State private var displayMode: DisplayMode = .capacity

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HStack(alignment: .center) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(displayMode == .capacity ? "Protected Pool Capacity" : "Storage Breakdown & BeyondRAID Usage")
                            .font(.title3.weight(.semibold))
                        Text(displayMode == .capacity
                             ? "Usable protected space available to iSCSI volumes on \(snapshot.settings.name)."
                             : "How installed raw drive capacities map to protected storage, redundancy, and overhead.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }

                    Spacer()

                    Picker("Capacity View", selection: $displayMode) {
                        ForEach(DisplayMode.allCases) { mode in
                            Text(mode.rawValue).tag(mode)
                        }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .frame(width: 200)
                }

                if displayMode == .capacity {
                    CapacityPieDetailCard(snapshot: snapshot)
                } else {
                    StorageUsageBreakdownCard(snapshot: snapshot)
                }
            }
            .frame(maxWidth: 1020, alignment: .leading)
            .frame(maxWidth: .infinity)
            .padding(24)
        }
    }
}

private struct CapacityPieDetailCard: View {
    let snapshot: GortSnapshot

    private var usedPct: Int {
        Int((snapshot.capacity.usedFraction * 100.0).rounded())
    }

    private var freePct: Int {
        max(0, 100 - usedPct)
    }

    private var ringColor: Color {
        if snapshot.capacity.usedFraction >= Double(snapshot.options.redThresholdPercent) / 100.0 {
            return .red
        }
        if snapshot.capacity.usedFraction >= Double(snapshot.options.yellowThresholdPercent) / 100.0 {
            return .orange
        }
        return Color(red: 0.14, green: 0.78, blue: 0.36)
    }

    var body: some View {
        VStack(spacing: 24) {
            HStack(spacing: 36) {
                Spacer(minLength: 0)

                // Left readout: Used Space
                VStack(alignment: .trailing, spacing: 4) {
                    Text(GortFormat.binary(snapshot.capacity.usedProtected))
                        .font(.system(size: 26, weight: .bold, design: .rounded))
                        .foregroundStyle(ringColor)
                        .contentTransition(.numericText())
                    Text("Used Space (\(usedPct)%)")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.secondary)
                    Text(GortFormat.bytes(snapshot.capacity.usedProtected) + " decimal")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.tertiary)
                }
                .frame(minWidth: 150, alignment: .trailing)

                // Center Donut Chart with Alert Threshold Tick Marks
                ZStack {
                    Circle()
                        .stroke(Color.primary.opacity(0.09), lineWidth: 28)

                    Circle()
                        .trim(from: 0, to: snapshot.capacity.usedFraction)
                        .stroke(ringColor, style: StrokeStyle(lineWidth: 28, lineCap: .butt))
                        .rotationEffect(.degrees(-90))
                        .animation(.snappy(duration: 0.4), value: snapshot.capacity.usedFraction)

                    // Yellow & Red threshold markers around the perimeter
                    thresholdTick(percent: Double(snapshot.options.yellowThresholdPercent), color: .orange)
                    thresholdTick(percent: Double(snapshot.options.redThresholdPercent), color: .red)

                    VStack(spacing: 2) {
                        Text(GortFormat.binary(snapshot.capacity.totalProtected))
                            .font(.system(.title3, design: .rounded, weight: .bold))
                            .contentTransition(.numericText())
                        Text("Total Usable")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(14)
                    .background(Color(nsColor: .windowBackgroundColor).opacity(0.9), in: Circle())
                    .overlay(Circle().strokeBorder(Color.primary.opacity(0.08), lineWidth: 1))
                }
                .frame(width: 220, height: 220)

                // Right readout: Free Space
                VStack(alignment: .leading, spacing: 4) {
                    Text(GortFormat.binary(snapshot.capacity.freeProtected))
                        .font(.system(size: 26, weight: .bold, design: .rounded))
                        .contentTransition(.numericText())
                    Text("Free Space (\(freePct)%)")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.secondary)
                    Text(GortFormat.bytes(snapshot.capacity.freeProtected) + " decimal")
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.tertiary)
                }
                .frame(minWidth: 150, alignment: .leading)

                Spacer(minLength: 0)
            }
            .padding(.vertical, 12)

            Divider()

            HStack(spacing: 20) {
                Label("Yellow Warning at \(Int(snapshot.options.yellowThresholdPercent))%", systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                Label("Red Critical at \(Int(snapshot.options.redThresholdPercent))%", systemImage: "exclamationmark.octagon.fill")
                    .foregroundStyle(.red)
                Spacer()
                Text("\(snapshot.litCapacityLEDCount) / 10 front-panel blue LEDs lit")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            .font(.caption)
        }
        .gortCard(padding: 24)
    }

    private func thresholdTick(percent: Double, color: Color) -> some View {
        let angle = Angle.degrees((percent / 100.0) * 360.0 - 90.0)
        return Capsule()
            .fill(color)
            .frame(width: 3, height: 14)
            .offset(y: -110)
            .rotationEffect(angle + .degrees(90))
            .help("Alert threshold: \(Int(percent))%")
    }
}

private struct StorageUsageBreakdownCard: View {
    let snapshot: GortSnapshot

    private var populatedBays: [ESADriveBay] {
        snapshot.bays.filter(\.isPopulated)
    }

    private var capacityBays: [ESADriveBay] {
        populatedBays.filter { $0.effectiveCapacity > 0 }
    }

    private var rawDiskSum: UInt64 {
        capacityBays.reduce(0) { $0 + $1.effectiveCapacity }
    }

    private var drivesEquation: String {
        if capacityBays.isEmpty {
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
            let size = GortFormat.exactTerabytes(item.cap)
            return item.count > 1 ? "\(item.count) × \(size)" : size
        }.joined(separator: " + ")
        return "Drives: \(terms) = \(GortFormat.exactTerabytes(rawDiskSum)) (\(GortFormat.binary(rawDiskSum)) actual*)"
    }

    /// Computes BeyondRAID's 4 storage buckets matching OEM Dashboard's Usage bar:
    /// Available for data, Reserved for expansion, Used for protection, and Overhead.
    private var breakdown: (available: UInt64, reserved: UInt64, protection: UInt64, overhead: UInt64) {
        let available = snapshot.capacity.totalProtected
        let reserved = snapshot.capacity.totalUnprotected
        guard rawDiskSum > available + reserved else {
            return (available, reserved, 0, 0)
        }
        let remainder = rawDiskSum - available - reserved
        let sortedCaps = capacityBays.map(\.effectiveCapacity).sorted(by: >)
        let paritySlots = snapshot.options2.dualDiskRedundancy ? 2 : 1
        let expectedParity = sortedCaps.prefix(paritySlots).reduce(0, +)
        let protection = min(remainder, expectedParity)
        let overhead = remainder - protection
        return (available, reserved, protection, overhead)
    }

    var body: some View {
        let b = breakdown
        let total = max(1.0, Double(b.available + b.reserved + b.protection + b.overhead))

        VStack(alignment: .leading, spacing: 20) {
            VStack(alignment: .leading, spacing: 6) {
                Text("How your storage is being used:")
                    .font(.headline)
                Text(drivesEquation)
                    .font(.subheadline.monospaced())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }

            // Full-width horizontal BeyondRAID stacked bar
            GeometryReader { geo in
                HStack(spacing: 2) {
                    segment(width: geo.size.width * (Double(b.available) / total), color: Color(nsColor: .labelColor).opacity(0.85))
                    segment(width: geo.size.width * (Double(b.reserved) / total), color: GortPalette.capacityBlue)
                    segment(width: geo.size.width * (Double(b.protection) / total), color: GortPalette.beyondRaidAmber)
                    segment(width: geo.size.width * (Double(b.overhead) / total), color: Color.secondary.opacity(0.55))
                }
            }
            .frame(height: 22)
            .padding(3)
            .background(Color.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 8, style: .continuous))

            // 4-column legend matching OEM Dashboard
            HStack(alignment: .top, spacing: 16) {
                UsageLegendTile(
                    swatch: Color(nsColor: .labelColor).opacity(0.85),
                    value: GortFormat.binary(b.available),
                    title: "Available for data",
                    subtitle: "\(GortFormat.binary(snapshot.capacity.freeProtected)) free"
                )
                UsageLegendTile(
                    swatch: GortPalette.capacityBlue,
                    value: GortFormat.binary(b.reserved),
                    title: "Reserved for expansion",
                    subtitle: "Unprotected tail"
                )
                UsageLegendTile(
                    swatch: GortPalette.beyondRaidAmber,
                    value: GortFormat.binary(b.protection),
                    title: "Used for protection",
                    subtitle: snapshot.options2.dualDiskRedundancy ? "Dual-disk parity" : "Single-disk parity"
                )
                UsageLegendTile(
                    swatch: Color.secondary.opacity(0.55),
                    value: GortFormat.binary(b.overhead),
                    title: "Overhead",
                    subtitle: "System & metadata"
                )
            }

            Divider()

            Text("*Drive manufacturers measure 1 GB = 1,000³ bytes (decimal), while operating systems and BeyondRAID calculate usable capacity using 1 GiB = 1,024³ bytes (binary). For example, a 12 TB drive provides ~10.91 TiB of actual usable space.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .gortCard(padding: 24)
    }

    @ViewBuilder
    private func segment(width: CGFloat, color: Color) -> some View {
        if width >= 1 {
            RoundedRectangle(cornerRadius: 4, style: .continuous)
                .fill(color)
                .frame(width: max(4, width))
        }
    }
}

private struct UsageLegendTile: View {
    let swatch: Color
    let value: String
    let title: String
    let subtitle: String

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 7) {
                RoundedRectangle(cornerRadius: 3, style: .continuous)
                    .fill(swatch)
                    .frame(width: 12, height: 12)
                Text(value)
                    .font(.system(.headline, design: .rounded, weight: .bold))
                    .contentTransition(.numericText())
            }
            Text(title)
                .font(.caption.weight(.medium))
            Text(subtitle)
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

// MARK: - Bay Inspector Card

struct BayInspectorCard: View {
    let bay: ESADriveBay
    let store: GortMonitorStore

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
                    .help("Inject hardware events into Bay \(bay.id + 1) on the running simulator")
                }

                Text(bay.led.rawValue)
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(GortPalette.ledColor(bay.led).opacity(0.16), in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                    .foregroundStyle(GortPalette.ledColor(bay.led))
            }

            if bay.isPopulated {
                Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 8) {
                    InspectorRow(key: "Drive Model", value: bay.manufacturer.isEmpty ? bay.model : bay.manufacturer)
                    InspectorRow(key: "Media Tier", value: bay.diskKind == .ssd ? "2.5\" SATA SSD (Tiering)" : "3.5\" SATA HDD")
                    InspectorRow(key: "Raw Capacity", value: GortFormat.bytes(bay.effectiveCapacity))
                    InspectorRow(key: "Serial Number", value: bay.serialNumber.isEmpty ? "—" : bay.serialNumber, monospaced: true)
                    InspectorRow(key: "Firmware", value: bay.firmwareRevision.isEmpty ? "—" : bay.firmwareRevision, monospaced: true)
                    InspectorRow(key: "Temperature", value: bay.temperatureCelsius > 0 ? "\(bay.temperatureCelsius) °C" : "—")
                    if bay.diskKind == .ssd {
                        InspectorRow(key: "SSD Endurance", value: "\(bay.lifeRemainingPercent)% remaining")
                    }
                    InspectorRow(key: "Spindle Speed", value: bay.rotationalSpeedText, monospaced: true)
                    InspectorRow(key: "I/O Errors", value: String(bay.errorCount))
                }
            } else {
                ContentUnavailableView(
                    "Bay \(bay.id + 1) Empty",
                    systemImage: "tray",
                    description: Text("Insert a 3.5\" SATA HDD or 2.5\" SATA SSD to expand protected capacity.")
                )
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .gortCard(padding: 16)
    }
}

// MARK: - Recent Device Event Log Preview Card

struct LiveEventLogCard: View {
    let store: GortMonitorStore
    var onOpenLog: () -> Void = {}

    private var recentRecords: [UserEventRecord] {
        guard let records = store.userEventLog?.records else { return [] }
        return Array(records.suffix(4).reversed())
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Label("Recent Device Events", systemImage: "list.bullet.rectangle.portrait")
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

                Button("View All…", action: onOpenLog)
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
                         ? "Loading event log from array…"
                         : "No device event records loaded yet.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Spacer()
                    if !store.isFetchingUserEventLog && store.isConnected {
                        Button("Fetch Events") {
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
        .gortCard(padding: 16)
    }
}

// MARK: - Volumes Section

struct VolumesListView: View {
    let snapshot: GortSnapshot
    let store: GortMonitorStore

    @State private var showAddForm = false
    @State private var confirmDeleteLUN: UInt8?
    @State private var renameTarget: ESALUNVolume?
    @State private var chapTarget: ESALUNVolume?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(alignment: .center) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("Thin-Provisioned iSCSI Volumes")
                            .font(.title3.weight(.semibold))
                        Text("Target portals serve iSCSI on TCP 3260. Provision, rename, or configure initiator access.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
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
                            onConfigureCHAP: { chapTarget = vol },
                            onRename: { renameTarget = vol },
                            onDelete: { confirmDeleteLUN = vol.lunID }
                        )
                    }
                }
            }
            .frame(maxWidth: 1020, alignment: .leading)
            .frame(maxWidth: .infinity)
            .padding(22)
        }
        .onAppear { confirmDeleteLUN = nil; renameTarget = nil; chapTarget = nil }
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
            RenameVolumeSheet(volume: vol, store: store)
        }
        .sheet(item: $chapTarget) { vol in
            CHAPConfigSheet(volume: vol, store: store)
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

private struct CapacityBar: View {
    let fraction: Double
    var tint: Color = GortPalette.capacityBlue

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
    let snapshot: GortSnapshot
    let store: GortMonitorStore
    let volume: ESALUNVolume
    let onConfigureCHAP: () -> Void
    let onRename: () -> Void
    let onDelete: () -> Void

    @State private var copiedIQN = false

    private var usedFraction: Double {
        guard volume.maxCapacityBytes > 0 else { return 0 }
        return min(1.0, max(0.0, Double(volume.usedCapacityBytes) / Double(volume.maxCapacityBytes)))
    }

    private var activePortals: [String] {
        var ips: [String] = []
        let active = store.activeHostAddress
        let nicIPs = snapshot.networkInterfaces
            .map { $0.ipAddress.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && $0 != "0.0.0.0" }
        if !active.isEmpty && nicIPs.contains(active) {
            ips.append(active)
        }
        for ip in nicIPs where !ips.contains(ip) {
            ips.append(ip)
        }
        if ips.isEmpty && !snapshot.options2.port1IPAddress.isEmpty && snapshot.options2.port1IPAddress != "0.0.0.0" {
            ips.append(snapshot.options2.port1IPAddress)
        }
        return ips
    }

    private var portalsSummary: String {
        activePortals.map { "\($0):3260" }.joined(separator: ", ")
    }

    private var formatBadgeTint: Color {
        switch volume.partitionFormat {
        case .unformatted:
            return .orange
        case .hfsPlus, .ntfs, .ext2, .fat32:
            return .secondary
        case .unrecognized, .multiVolume, .coreStorage, .unknown:
            return .secondary
        }
    }

    private var formatHelpText: String {
        switch volume.partitionFormat {
        case .fat32:
            return "Filesystem reported by Drobo firmware (FAT32, 0x00). Note: B810i fw 2.0.1 does not look up FAT32 labels in GetFsName and may show mojibake on refresh."
        case .unformatted:
            return "Unformatted LUN reported by Drobo firmware (0x01). Mount over iSCSI and format/name in Disk Utility or your host OS."
        case .ntfs:
            return "Filesystem reported by Drobo firmware (NTFS, 0x02)."
        case .hfsPlus:
            return "Filesystem reported by Drobo firmware (HFS+, 0x04)."
        case .ext2:
            return "Filesystem reported by Drobo firmware (Ext2, 0x08)."
        case .multiVolume:
            return "Multiple partitions reported by Drobo firmware (0x10). Individual partition labels are omitted."
        case .unrecognized:
            return "Unrecognized partition format reported by Drobo firmware (0x40). Modern filesystems such as APFS or exFAT are not recognized by B810i fw 2.0.1."
        case .coreStorage:
            return "Apple CoreStorage partition format reported by Drobo firmware (0x03000000)."
        case .unknown(let code):
            return String(format: "Partition format code 0x%08x reported by Drobo firmware.", code)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 12) {
                Image(systemName: "externaldrive.connected.to.line.below.fill")
                    .font(.title2)
                    .foregroundStyle(GortPalette.capacityBlue)

                VStack(alignment: .leading, spacing: 2) {
                    Text(volume.name.isEmpty ? "LUN \(volume.lunID)" : volume.name)
                        .font(.headline)
                    Text("LUN \(volume.lunID) · ID \(String(volume.uniqueID)) · \(GortFormat.exactTerabytes(volume.maxCapacityBytes)) provisioned · \(volume.usedCapacityBytes > 0 ? GortFormat.binary(volume.usedCapacityBytes) + " used" : "usage reported by host OS")")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }

                Spacer()

                Text(volume.partitionFormat.displayName)
                    .font(.caption.weight(.medium))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(formatBadgeTint.opacity(volume.partitionFormat == .unformatted ? 0.14 : 0.10), in: Capsule())
                    .foregroundStyle(formatBadgeTint)
                    .help(formatHelpText)

                if volume.chapEnabled {
                    Label("CHAP", systemImage: "key.fill")
                        .font(.caption.weight(.medium))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Color.green.opacity(0.14), in: Capsule())
                        .foregroundStyle(.green)
                        .help("Per-LUN iSCSI CHAP authentication is enabled (TCP 3260)")
                }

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

                    if !portalsSummary.isEmpty {
                        Text("(\(portalsSummary))")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.tertiary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                            .textSelection(.enabled)
                    }

                    Button {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(volume.iSCSITargetName, forType: .string)
                        copiedIQN = true
                        Task {
                            try? await Task.sleep(for: .seconds(1.6))
                            copiedIQN = false
                        }
                    } label: {
                        Label(copiedIQN ? "Copied" : "Copy IQN", systemImage: copiedIQN ? "checkmark" : "doc.on.doc")
                            .font(.caption)
                    }
                    .buttonStyle(.borderless)
                }

                Spacer()

                HStack(spacing: 8) {
                    Button(volume.chapEnabled ? "CHAP…" : "Set CHAP…", action: onConfigureCHAP)
                    Button("Rename…", action: onRename)
                    Button("Delete…", role: .destructive, action: onDelete)
                }
                .controlSize(.small)
                .disabled(store.isReadOnlyLocked)
            }
        }
        .gortCard()
    }
}

// MARK: - Safe Mode Inline Notice

private struct SafeModeInlineNotice: View {
    let store: GortMonitorStore

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "lock.shield.fill")
                .foregroundStyle(.green)
            Text("Read-Only Safe Mode is active. Unlock writes to modify volumes or device settings.")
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

// MARK: - Add / Rename Volume Sheets (Await Result Before Dismiss)

struct AddVolumeSheet: View {
    @Environment(\.dismiss) private var dismiss
    let store: GortMonitorStore

    @State private var format: ESACreationFormat = .unformatted
    @State private var name = ""
    @State private var sizeGB: Double = 2000
    @State private var isSubmitting = false
    @State private var errorMessage: String?

    private var canSubmit: Bool {
        if isSubmitting || store.isReadOnlyLocked { return false }
        if format == .fat32 {
            return !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        return true
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 4) {
                Text("New iSCSI Volume")
                    .font(.title3.weight(.semibold))
                Text("Provisions a thin-provisioned LUN up to the selected maximum capacity.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("Initialization")
                    .font(.subheadline.weight(.medium))
                Picker("Initialization", selection: $format) {
                    Text("Unformatted (Host OS)").tag(ESACreationFormat.unformatted)
                    Text("FAT32 (On-Device)").tag(ESACreationFormat.fat32)
                }
                .labelsHidden()
                .pickerStyle(.segmented)
            }

            if format == .unformatted {
                Label(
                    "Creates an unformatted LUN (0xea 0x12). Connect over iSCSI and format/name it as APFS, HFS+, exFAT, or NTFS in Disk Utility or your host OS.",
                    systemImage: "info.circle"
                )
                .font(.caption)
                .foregroundStyle(.secondary)
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    TextField("FAT32 Volume Label", text: $name)
                        .textFieldStyle(.roundedBorder)
                    Label(
                        "Formats FAT32 on-device (0xea 0x10). Note: B810i firmware 2.0.1 has a FAT32 label cache quirk and may display mojibake on refresh unless reformatted in your host OS.",
                        systemImage: "exclamationmark.triangle"
                    )
                    .font(.caption)
                    .foregroundStyle(.orange)
                }
            }

            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("Maximum Capacity:")
                        .font(.subheadline.weight(.medium))
                    Spacer()
                    TextField("GB", value: $sizeGB, format: .number)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 90)
                        .multilineTextAlignment(.trailing)
                    Text("GB (\(GortFormat.exactTerabytes(UInt64(max(100, sizeGB)) * 1_000_000_000)))")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }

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

            if let errorMessage {
                Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            HStack {
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(isSubmitting)
                Spacer()
                if isSubmitting {
                    ProgressView().controlSize(.small)
                }
                Button("Add Volume") {
                    let cleanName = format == .fat32
                        ? name.trimmingCharacters(in: .whitespacesAndNewlines)
                        : ""
                    let bytes = UInt64(max(100, min(64_000, sizeGB))) * 1_000_000_000
                    isSubmitting = true
                    errorMessage = nil
                    Task {
                        let ok = await store.addVolume(name: cleanName, maxCapacityBytes: bytes, format: format)
                        isSubmitting = false
                        if ok {
                            dismiss()
                        } else {
                            errorMessage = store.lastError ?? "Failed to create volume."
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(!canSubmit)
            }
        }
        .padding(24)
        .frame(width: 480)
    }
}

struct RenameVolumeSheet: View {
    @Environment(\.dismiss) private var dismiss
    let volume: ESALUNVolume
    let store: GortMonitorStore

    @State private var name: String
    @State private var isSubmitting = false
    @State private var errorMessage: String?

    init(volume: ESALUNVolume, store: GortMonitorStore) {
        self.volume = volume
        self.store = store
        _name = State(initialValue: volume.name)
    }

    private var supportsCachedRename: Bool {
        volume.partitionFormat.exposesVolumeName
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .firstTextBaseline) {
                Text("Rename Volume (LUN \(volume.lunID))")
                    .font(.title3.weight(.semibold))
                Spacer()
                Text(volume.partitionFormat.displayName)
                    .font(.caption.weight(.medium))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Color.primary.opacity(0.08), in: Capsule())
                    .foregroundStyle(.secondary)
            }

            if !supportsCachedRename {
                VStack(alignment: .leading, spacing: 6) {
                    Label(
                        "Drobo rename has no effect for \(volume.partitionFormat.displayName) volumes",
                        systemImage: "exclamationmark.triangle.fill"
                    )
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.orange)

                    Text("B810i firmware 2.0.1 does not read or display names for \(volume.partitionFormat.displayName.lowercased()) volumes (such as APFS, exFAT, or unformatted LUNs) and ignores cached label updates. Please rename this volume manually in your host OS (Finder, Disk Utility, or Windows Explorer) while mounted over iSCSI.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    Label(
                        "Updates Drobo RAM display cache only — does not rename on disk",
                        systemImage: "exclamationmark.triangle.fill"
                    )
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.orange)

                    Text(
                        volume.partitionFormat == .fat32
                        ? "This only updates the controller's in-memory label (0x55 0x0d) and does not modify the FAT32 filesystem. Because B810i fw 2.0.1 lacks FAT32 label lookup, it may revert to mojibake (湕湫睯⁮楦敬祳瑳浥) on refresh. Please rename the volume manually in Finder, Disk Utility, or Windows Explorer for a permanent change."
                        : "This only updates the controller's temporary RAM cache (0x55 0x0d) for HFS+/NTFS/Ext2 and does not modify the filesystem on disk. Please rename the volume manually in Finder, Disk Utility, or Windows Explorer for a permanent change."
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            }

            TextField("Volume Name", text: $name)
                .textFieldStyle(.roundedBorder)
                .disabled(!supportsCachedRename)

            if let errorMessage {
                Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            HStack {
                Button(supportsCachedRename ? "Cancel" : "Close", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(isSubmitting)
                Spacer()
                if isSubmitting {
                    ProgressView().controlSize(.small)
                }
                if supportsCachedRename {
                    Button("Save Cache Label") {
                        let clean = name.trimmingCharacters(in: .whitespacesAndNewlines)
                        isSubmitting = true
                        errorMessage = nil
                        Task {
                            let ok = await store.renameVolume(lunID: volume.lunID, to: clean)
                            isSubmitting = false
                            if ok {
                                dismiss()
                            } else {
                                errorMessage = store.lastError ?? "Failed to rename volume."
                            }
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(isSubmitting || store.isReadOnlyLocked || name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
        .padding(24)
        .frame(width: 470)
    }
}

struct CHAPConfigSheet: View {
    @Environment(\.dismiss) private var dismiss
    let volume: ESALUNVolume
    let store: GortMonitorStore

    @State private var secret = ""
    @State private var confirmSecret = ""
    @State private var revealSecret = false
    @State private var isSubmitting = false
    @State private var errorMessage: String?

    private var secretUTF8Count: Int { secret.utf8.count }
    private var isOverLimit: Bool { secretUTF8Count > ESAModePageCodec.maxCHAPSecretUTF8Bytes }
    private var secretsMatch: Bool { secret == confirmSecret }
    private var canSave: Bool {
        !isSubmitting && !store.isReadOnlyLocked && secretUTF8Count > 0 && !isOverLimit && secretsMatch
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("iSCSI CHAP Authentication (LUN \(volume.lunID))")
                        .font(.title3.weight(.semibold))
                    Text(volume.name.isEmpty ? "LUN \(volume.lunID)" : volume.name)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Label(
                    volume.chapEnabled ? "Enabled" : "Not Set",
                    systemImage: volume.chapEnabled ? "key.fill" : "key"
                )
                .font(.caption.weight(.medium))
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(
                    (volume.chapEnabled ? Color.green : Color.secondary).opacity(0.14),
                    in: Capsule()
                )
                .foregroundStyle(volume.chapEnabled ? .green : .secondary)
            }

            Text("Enforced per LUN by the B810i iSCSI target on TCP 3260. Configure the same secret in ATTO XtendSAN before reconnecting this volume.")
                .font(.callout)
                .foregroundStyle(.secondary)

            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("CHAP Secret")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text("\(secretUTF8Count)/\(ESAModePageCodec.maxCHAPSecretUTF8Bytes) bytes")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(isOverLimit ? .red : .secondary)
                    Button(revealSecret ? "Hide" : "Show") {
                        revealSecret.toggle()
                    }
                    .buttonStyle(.borderless)
                    .font(.caption)
                }

                Group {
                    if revealSecret {
                        TextField("1–16 UTF-8 bytes", text: $secret)
                    } else {
                        SecureField("1–16 UTF-8 bytes", text: $secret)
                    }
                }
                .textFieldStyle(.roundedBorder)

                Group {
                    if revealSecret {
                        TextField("Confirm CHAP Secret", text: $confirmSecret)
                    } else {
                        SecureField("Confirm CHAP Secret", text: $confirmSecret)
                    }
                }
                .textFieldStyle(.roundedBorder)

                if isOverLimit {
                    Text("Firmware caps CHAP secrets at \(ESAModePageCodec.maxCHAPSecretUTF8Bytes) UTF-8 bytes.")
                        .font(.caption)
                        .foregroundStyle(.red)
                } else if !confirmSecret.isEmpty && !secretsMatch {
                    Text("Secrets do not match.")
                        .font(.caption)
                        .foregroundStyle(.red)
                }
            }

            if let errorMessage {
                Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            HStack {
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(isSubmitting)

                if volume.chapEnabled {
                    Button("Disable CHAP", role: .destructive) {
                        isSubmitting = true
                        errorMessage = nil
                        Task {
                            let ok = await store.setCHAP(lunID: volume.lunID, secret: "")
                            isSubmitting = false
                            if ok {
                                dismiss()
                            } else {
                                errorMessage = store.lastError ?? "Failed to disable CHAP."
                            }
                        }
                    }
                    .disabled(isSubmitting || store.isReadOnlyLocked)
                }

                Spacer()

                if isSubmitting {
                    ProgressView().controlSize(.small)
                }

                Button(volume.chapEnabled ? "Update Secret" : "Enable CHAP") {
                    isSubmitting = true
                    errorMessage = nil
                    let newSecret = secret
                    Task {
                        let ok = await store.setCHAP(lunID: volume.lunID, secret: newSecret)
                        isSubmitting = false
                        if ok {
                            dismiss()
                        } else {
                            errorMessage = store.lastError ?? "Failed to update CHAP secret."
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(!canSave)
            }
        }
        .padding(24)
        .frame(width: 460)
    }
}

// MARK: - Settings & Tools Section (Native macOS Grouped Form)

struct NetworkAndSettingsView: View {
    let snapshot: GortSnapshot
    let store: GortMonitorStore

    @AppStorage("gort.showMenuBarExtra") private var showMenuBarExtra: Bool = true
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

    @State private var isSavingIdentity = false
    @State private var isSavingPolicy = false
    @State private var isSavingAlerts = false
    @State private var isRunningTool = false

    @State private var lastSynced: GortSnapshot?

    private func clampedBrightness(_ level: UInt16) -> Double {
        Double(ESADimScale.position(forRaw: level))
    }

    private func syncFromSnapshot(_ snap: GortSnapshot, force: Bool = false) {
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

    private var nameDirty: Bool {
        let trimmed = editedName.trimmingCharacters(in: .whitespacesAndNewlines)
        return !trimmed.isEmpty && trimmed != snapshot.settings.name
    }

    private var brightnessDirty: Bool {
        Int(brightness) != Int(clampedBrightness(snapshot.ledDimLevel))
    }

    private var policyDirty: Bool {
        dualRedundancy != snapshot.options2.dualDiskRedundancy
            || spinDownMinutes != snapshot.options2.spinDownDelayMinutes
    }

    private var alertsDirty: Bool {
        yellowPct != min(98, max(50, Int(snapshot.options.yellowThresholdPercent)))
            || redPct != min(99, max(60, Int(snapshot.options.redThresholdPercent)))
            || realtimeCheck != snapshot.options.realtimeDataCheck
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                if store.isReadOnlyLocked {
                    SafeModeInlineNotice(store: store)
                        .padding(.horizontal, 20)
                        .padding(.top, 16)
                }

                Form {
                    // Section 1: Tools & Power (Matching OEM Dashboard "Tools")
                    Section {
                        LabeledContent("Identify Hardware") {
                            Button {
                                isRunningTool = true
                                Task {
                                    await store.identifyArray()
                                    isRunningTool = false
                                }
                            } label: {
                                Label("Blink Front-Panel LEDs", systemImage: "light.beacon.max")
                            }
                            .disabled(store.isReadOnlyLocked || isRunningTool)
                        }

                        LabeledContent("Power & Restart") {
                            HStack(spacing: 10) {
                                Button {
                                    confirmRestart = true
                                } label: {
                                    Label("Restart…", systemImage: "arrow.clockwise")
                                }
                                .disabled(store.isReadOnlyLocked || isRunningTool)

                                Button(role: .destructive) {
                                    confirmShutdown = true
                                } label: {
                                    Label("Shut Down…", systemImage: "power")
                                }
                                .disabled(store.isReadOnlyLocked || isRunningTool)
                            }
                        }
                    } header: {
                        Text("Tools & Power")
                    } footer: {
                        Text("Always eject mounted iSCSI volumes in Finder before restarting or shutting down.")
                    }

                    // Section 2: Identity & Bezel LEDs
                    Section("Chassis Identity & Bezel") {
                        LabeledContent("Device Name") {
                            HStack(spacing: 10) {
                                TextField("", text: $editedName, prompt: Text("Array Name"))
                                    .labelsHidden()
                                    .textFieldStyle(.roundedBorder)
                                    .frame(maxWidth: 230)
                                Button(isSavingIdentity ? "Saving…" : "Rename") {
                                    isSavingIdentity = true
                                    Task {
                                        await store.renameDevice(editedName)
                                        isSavingIdentity = false
                                    }
                                }
                                .disabled(store.isReadOnlyLocked || !nameDirty || isSavingIdentity)
                            }
                        }
                        .disabled(store.isReadOnlyLocked)

                        LabeledContent("Bezel LED Brightness") {
                            HStack(spacing: 10) {
                                Slider(value: $brightness, in: 1...10, step: 1)
                                    .frame(maxWidth: 180)
                                Text("\(Int(brightness))/10")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                                    .frame(width: 34, alignment: .trailing)
                                Button("Apply") {
                                    isSavingIdentity = true
                                    Task {
                                        await store.updateLEDBrightness(UInt16(brightness))
                                        isSavingIdentity = false
                                    }
                                }
                                .disabled(store.isReadOnlyLocked || !brightnessDirty || isSavingIdentity)
                            }
                        }
                        .disabled(store.isReadOnlyLocked)
                    }

                    // Section 3: Protection & Alert Policy
                    Section("Protection & Alert Policy") {
                        Toggle("Dual-Disk Redundancy (survives 2 drive failures)", isOn: $dualRedundancy)
                            .disabled(store.isReadOnlyLocked)

                        Picker("Drive Spin-Down", selection: $spinDownMinutes) {
                            Text("Never").tag(UInt16(0))
                            if ![0, 15, 30, 60].contains(Int(spinDownMinutes)) {
                                Text("\(spinDownMinutes) minutes").tag(spinDownMinutes)
                            }
                            Text("15 minutes").tag(UInt16(15))
                            Text("30 minutes").tag(UInt16(30))
                            Text("60 minutes").tag(UInt16(60))
                        }
                        .disabled(store.isReadOnlyLocked)

                        if policyDirty {
                            LabeledContent("") {
                                Button(isSavingPolicy ? "Applying…" : "Apply Protection Policy") {
                                    isSavingPolicy = true
                                    Task {
                                        await store.updateOptions2(dualDiskRedundancy: dualRedundancy, spinDownMinutes: spinDownMinutes)
                                        isSavingPolicy = false
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                                .disabled(store.isReadOnlyLocked || isSavingPolicy)
                            }
                        }

                        Stepper("Yellow Warning Threshold: \(yellowPct)%", value: $yellowPct, in: 50...95, step: 5)
                            .monospacedDigit()
                            .disabled(store.isReadOnlyLocked)

                        Stepper("Red Critical Threshold: \(redPct)%", value: $redPct, in: 60...99, step: 1)
                            .monospacedDigit()
                            .disabled(store.isReadOnlyLocked)

                        Toggle("Background Data Scrubbing & Verification", isOn: $realtimeCheck)
                            .disabled(store.isReadOnlyLocked)

                        if alertsDirty {
                            LabeledContent("") {
                                Button(isSavingAlerts ? "Applying…" : "Apply Alert Thresholds") {
                                    isSavingAlerts = true
                                    Task {
                                        await store.updateOptions(
                                            yellowPercent: UInt8(yellowPct),
                                            redPercent: UInt8(max(redPct, yellowPct + 1)),
                                            realtimeCheck: realtimeCheck
                                        )
                                        isSavingAlerts = false
                                    }
                                }
                                .buttonStyle(.borderedProminent)
                                .disabled(store.isReadOnlyLocked || isSavingAlerts)
                            }
                        }
                    }

                    // Section 4: Ethernet & iSCSI Portals
                    Section {
                        HStack(spacing: 12) {
                            ForEach(snapshot.networkInterfaces.prefix(2)) { iface in
                                let active = iface.ipAddress != "0.0.0.0"
                                VStack(alignment: .leading, spacing: 8) {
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

                                    Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 5) {
                                        InspectorRow(key: "IPv4", value: iface.ipAddress, monospaced: true)
                                        InspectorRow(key: "Subnet", value: iface.subnetMask, monospaced: true)
                                        InspectorRow(key: "Gateway", value: iface.gateway, monospaced: true)
                                    }
                                }
                                .padding(12)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(Color.primary.opacity(0.03), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                                .overlay(
                                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                                        .strokeBorder(Color.primary.opacity(0.06), lineWidth: 1)
                                )
                            }
                        }

                        HStack {
                            Spacer()
                            Button {
                                showNetworkEditor = true
                            } label: {
                                Label("Edit Port Settings…", systemImage: "slider.horizontal.3")
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                            .disabled(store.isReadOnlyLocked)
                        }
                    } header: {
                        Text("Ethernet & iSCSI Portals (TCP 3260)")
                    }

                    // Section 5: Menu-Bar Helper
                    Section {
                        Toggle("Show Menu-Bar Status Icon", isOn: $showMenuBarExtra)
                        Toggle("Start GORT Menu Helper at Login", isOn: $menuHelperEnabled)
                            .disabled(!isMenuHelperEmbedded)
                            .onChange(of: menuHelperEnabled) { oldValue, enabled in
                                guard oldValue != enabled else { return }
                                updateLoginItem(enabled: enabled)
                            }
                        if !helperStatusText.isEmpty {
                            Text(helperStatusText)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    } header: {
                        Text("Menu-Bar Health Monitor")
                    } footer: {
                        Text("Runs GORT Menu Helper in the macOS menu bar to surface drive failures, rebuilds, and capacity warnings.")
                    }
                }
                .formStyle(.grouped)
                .scrollDisabled(true)
            }
            .frame(maxWidth: 860, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .onAppear {
            syncFromSnapshot(snapshot, force: true)
            refreshLoginItemStatus()
        }
        .onChange(of: snapshot) { _, newSnapshot in syncFromSnapshot(newSnapshot) }
        .confirmationDialog("Shut down \(snapshot.settings.name)?", isPresented: $confirmShutdown) {
            Button("Shut Down", role: .destructive) {
                Task { await store.shutdownArray() }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This powers off the array controller. Make sure all mounted iSCSI volumes are ejected on macOS first — data in still-mounted volumes may be lost.")
        }
        .confirmationDialog("Restart \(snapshot.settings.name)?", isPresented: $confirmRestart) {
            Button("Restart Array", role: .destructive) {
                Task { await store.restartArray() }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("All active iSCSI sessions will be interrupted.")
        }
        .sheet(isPresented: $showNetworkEditor) {
            NetworkConfigSheet(snapshot: snapshot, store: store)
        }
    }

    private static let menuHelperBundleID = "com.gortcontrol.GortMenuHelper"

    private var isMenuHelperEmbedded: Bool {
        let loginItemsURL = Bundle.main.bundleURL
            .appendingPathComponent("Contents/Library/LoginItems", isDirectory: true)
        let directURL = loginItemsURL.appendingPathComponent("GortMenuHelper.app", isDirectory: true)
        if FileManager.default.fileExists(atPath: directURL.path) {
            return true
        }
        guard let items = try? FileManager.default.contentsOfDirectory(
            at: loginItemsURL,
            includingPropertiesForKeys: nil
        ) else {
            return false
        }
        return items.contains { Bundle(url: $0)?.bundleIdentifier == Self.menuHelperBundleID }
    }

    private func refreshLoginItemStatus() {
        guard isMenuHelperEmbedded else {
            menuHelperEnabled = false
            helperStatusText = "Embed GORT Menu Helper (GortMenuHelper.app) in Contents/Library/LoginItems to enable Login Item registration."
            return
        }
        let status = SMAppService.loginItem(identifier: Self.menuHelperBundleID).status
        menuHelperEnabled = (status == .enabled)
        if status == .requiresApproval {
            helperStatusText = "Requires approval in System Settings → Login Items"
        } else {
            helperStatusText = ""
        }
    }

    private func updateLoginItem(enabled: Bool) {
        guard isMenuHelperEmbedded else {
            menuHelperEnabled = false
            helperStatusText = "Embed GORT Menu Helper (GortMenuHelper.app) in Contents/Library/LoginItems to enable Login Item registration."
            return
        }
        let service = SMAppService.loginItem(identifier: Self.menuHelperBundleID)
        let currentlyEnabled = (service.status == .enabled)
        guard currentlyEnabled != enabled else { return }
        do {
            if enabled {
                try service.register()
                helperStatusText = "Registered with Login Items"
            } else {
                try service.unregister()
                helperStatusText = "Removed from Login Items"
            }
        } catch {
            helperStatusText = "Could not update Login Item: \(error.localizedDescription)"
        }
    }
}

// MARK: - Network Port Configuration Sheet

struct NetworkConfigSheet: View {
    @Environment(\.dismiss) private var dismiss
    let store: GortMonitorStore

    @State private var p1IP: String
    @State private var p1Mask: String
    @State private var p1GW: String
    @State private var p1MTU: UInt16
    @State private var p2IP: String
    @State private var p2Mask: String
    @State private var p2GW: String
    @State private var p2MTU: UInt16
    @State private var isSubmitting = false
    @State private var errorMessage: String?

    init(snapshot: GortSnapshot, store: GortMonitorStore) {
        self.store = store
        let ifs = snapshot.networkInterfaces
        _p1IP = State(initialValue: ifs.first?.ipAddress ?? "0.0.0.0")
        _p1Mask = State(initialValue: ifs.first?.subnetMask ?? "255.255.255.0")
        _p1GW = State(initialValue: ifs.first?.gateway ?? "0.0.0.0")
        let m1 = UInt16(clamping: ifs.first?.mtu ?? 1500)
        _p1MTU = State(initialValue: m1 > 0 ? m1 : 1500)

        _p2IP = State(initialValue: ifs.count > 1 ? ifs[1].ipAddress : "0.0.0.0")
        _p2Mask = State(initialValue: ifs.count > 1 ? ifs[1].subnetMask : "255.255.255.0")
        _p2GW = State(initialValue: ifs.count > 1 ? ifs[1].gateway : "0.0.0.0")
        let m2 = UInt16(clamping: ifs.count > 1 ? ifs[1].mtu : 1500)
        _p2MTU = State(initialValue: m2 > 0 ? m2 : 1500)
    }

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
                Text("Update IPv4 address, subnet mask, gateway, and jumbo-frame MTU for each port.")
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
                .gortCard(padding: 12, cornerRadius: 10)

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
                .gortCard(padding: 12, cornerRadius: 10)
            }

            if !formValid {
                Text("Enter valid dotted IPv4 addresses (0.0.0.0 to disable unused fields).")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }

            if let errorMessage {
                Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            HStack {
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(isSubmitting)
                Spacer()
                if isSubmitting {
                    ProgressView().controlSize(.small)
                }
                Button("Apply Network Settings") {
                    isSubmitting = true
                    errorMessage = nil
                    Task {
                        let ok = await store.updateNetworkConfig(
                            port1IP: p1IP.trimmingCharacters(in: .whitespaces),
                            port1Subnet: p1Mask.trimmingCharacters(in: .whitespaces),
                            port1GW: p1GW.trimmingCharacters(in: .whitespaces),
                            port1MTU: p1MTU,
                            port2IP: p2IP.trimmingCharacters(in: .whitespaces),
                            port2Subnet: p2Mask.trimmingCharacters(in: .whitespaces),
                            port2GW: p2GW.trimmingCharacters(in: .whitespaces),
                            port2MTU: p2MTU
                        )
                        isSubmitting = false
                        if ok {
                            dismiss()
                        } else {
                            errorMessage = store.lastError ?? "Failed to update network settings."
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(isSubmitting || store.isReadOnlyLocked || !formValid)
            }
        }
        .padding(22)
        .frame(width: 590)
    }
}

// MARK: - Device Event Log & Application Safety Log

typealias ActivityLogView = EventLogSectionView

struct LogExportDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.plainText] }
    var text: String

    init(text: String) {
        self.text = text
    }

    init(configuration: ReadConfiguration) throws {
        if let data = configuration.file.regularFileContents {
            text = String(decoding: data, as: UTF8.self)
        } else {
            text = ""
        }
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: Data(text.utf8))
    }
}

struct EventLogSectionView: View {
    enum LogScope: String, CaseIterable, Identifiable {
        case device = "Device Event Log"
        case application = "Application & Safety Log"
        var id: String { rawValue }
    }

    let store: GortMonitorStore
    @State private var scope: LogScope = .device
    @State private var alertsOnly = false
    @State private var newestFirst = true
    @State private var showRawAndCodes = false
    @State private var searchText = ""
    @State private var copiedFeedback = false
    @State private var showExporter = false

    private var filteredDeviceRecords: [UserEventRecord] {
        var recs = store.userEventLog?.records ?? []
        if newestFirst {
            recs = recs.reversed()
        }
        if alertsOnly {
            recs = recs.filter { $0.severity != .green }
        }
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !q.isEmpty {
            recs = recs.filter {
                $0.message.lowercased().contains(q)
                    || $0.displayTimestamp.lowercased().contains(q)
                    || $0.timestamp.lowercased().contains(q)
                    || $0.raw.lowercased().contains(q)
                    || ($0.code.map { String($0).contains(q) } ?? false)
            }
        }
        return recs
    }

    private var filteredActivityEntries: [GortMonitorStore.ActivityEntry] {
        var entries = alertsOnly ? store.activityLog.filter { $0.severity > .healthy } : store.activityLog
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !q.isEmpty {
            entries = entries.filter { $0.message.lowercased().contains(q) }
        }
        return entries
    }

    private var exportedText: String {
        if scope == .device {
            if showRawAndCodes {
                return filteredDeviceRecords.map(\.raw).joined(separator: "\n")
            }
            return filteredDeviceRecords
                .map { rec in
                    let ts = rec.displayTimestamp.isEmpty ? "—" : rec.displayTimestamp
                    return "[\(rec.severity.rawValue.uppercased())] \(ts)  \(rec.message)"
                }
                .joined(separator: "\n")
        }
        return filteredActivityEntries
            .map { "[\($0.timestamp.formatted(date: .omitted, time: .standard))] \($0.message)" }
            .joined(separator: "\n")
    }

    @ViewBuilder
    private var scopePicker: some View {
        Picker("Log Source", selection: $scope) {
            Text("Device Log (\(store.userEventLog?.records.count ?? 0))").tag(LogScope.device)
            Text("Safety Log (\(store.activityLog.count))").tag(LogScope.application)
        }
        .labelsHidden()
        .pickerStyle(.segmented)
        .fixedSize()
    }

    @ViewBuilder
    private var filterControls: some View {
        Toggle("Alerts Only", isOn: $alertsOnly)
            .toggleStyle(.checkbox)
            .font(.caption)
            .fixedSize()

        if scope == .device {
            Toggle("Newest First", isOn: $newestFirst)
                .toggleStyle(.checkbox)
                .font(.caption)
                .fixedSize()

            Toggle("Raw", isOn: $showRawAndCodes)
                .toggleStyle(.checkbox)
                .font(.caption)
                .fixedSize()
                .help("Show event codes and raw firmware records")
        }
    }

    @ViewBuilder
    private var actionButtons: some View {
        if scope == .device {
            Button {
                Task { await store.refreshUserEventLog() }
            } label: {
                Label(store.isFetchingUserEventLog ? "Fetching…" : "Refresh", systemImage: "arrow.clockwise")
            }
            .fixedSize()
            .disabled(store.isFetchingUserEventLog || !store.isConnected)
        }

        Button {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(exportedText, forType: .string)
            copiedFeedback = true
            Task {
                try? await Task.sleep(for: .seconds(1.6))
                copiedFeedback = false
            }
        } label: {
            Label(copiedFeedback ? "Copied" : "Copy", systemImage: copiedFeedback ? "checkmark" : "doc.on.doc")
        }
        .fixedSize()
        .disabled(scope == .device ? filteredDeviceRecords.isEmpty : filteredActivityEntries.isEmpty)

        Button {
            showExporter = true
        } label: {
            Label("Export…", systemImage: "square.and.arrow.up")
        }
        .fixedSize()
        .disabled(scope == .device ? filteredDeviceRecords.isEmpty : filteredActivityEntries.isEmpty)

        if scope == .application {
            Button {
                store.clearActivityLog()
            } label: {
                Label("Clear", systemImage: "trash")
            }
            .fixedSize()
            .disabled(store.activityLog.isEmpty)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            // Top bar: Scope switcher + Search + Actions (adapts cleanly to narrow windows)
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 12) {
                    scopePicker

                    TextField("Filter events…", text: $searchText)
                        .textFieldStyle(.roundedBorder)
                        .frame(minWidth: 140, maxWidth: 220)

                    filterControls

                    Spacer(minLength: 8)

                    actionButtons
                }

                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 12) {
                        scopePicker
                        Spacer(minLength: 8)
                        actionButtons
                    }

                    HStack(spacing: 12) {
                        TextField("Filter events…", text: $searchText)
                            .textFieldStyle(.roundedBorder)
                            .frame(minWidth: 160, maxWidth: 260)

                        filterControls

                        Spacer(minLength: 0)
                    }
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
                        let formattedGen = UserEventTranslator.formatDisplayTimestamp(gen).display
                        Label("Last updated: \(formattedGen)", systemImage: "calendar")
                    }
                    if let decl = log.declaredNumRecords {
                        Text("Records: \(decl)")
                    }
                    Spacer()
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
                        Text("Loading device event history…")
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
                             ? "Click Refresh to fetch the persistent event history from your array."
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
                    Table(filteredDeviceRecords) {
                        TableColumn("") { rec in
                            EventSeverityLED(severity: rec.severity)
                                .frame(maxWidth: .infinity, alignment: .center)
                        }
                        .width(24)

                        TableColumn("Date") { rec in
                            let dateText = showRawAndCodes
                                ? (rec.timestamp.isEmpty ? "—" : rec.timestamp)
                                : (rec.displayTimestamp.isEmpty ? "—" : rec.displayTimestamp)
                            Text(dateText)
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                        .width(min: 165, ideal: 185, max: 215)

                        if showRawAndCodes {
                            TableColumn("Code") { rec in
                                if let code = rec.code {
                                    Text("#\(code)")
                                        .font(.caption.monospaced().weight(.semibold))
                                        .foregroundStyle(.secondary)
                                } else {
                                    Text("—")
                                        .font(.caption)
                                        .foregroundStyle(.tertiary)
                                }
                            }
                            .width(min: 55, ideal: 68, max: 85)
                        }

                        TableColumn("Description") { rec in
                            Text(showRawAndCodes ? rec.raw : rec.message)
                                .font(showRawAndCodes ? .caption.monospaced() : .subheadline)
                                .textSelection(.enabled)
                                .contextMenu {
                                    Button("Copy Description") {
                                        NSPasteboard.general.clearContents()
                                        NSPasteboard.general.setString("\(rec.displayTimestamp)  \(rec.message)", forType: .string)
                                    }
                                    Button("Copy Raw Device Line") {
                                        NSPasteboard.general.clearContents()
                                        NSPasteboard.general.setString(rec.raw, forType: .string)
                                    }
                                }
                        }
                    }
                }
            } else {
                if filteredActivityEntries.isEmpty {
                    ContentUnavailableView(
                        alertsOnly ? "No Warnings or Alerts" : "No Activity Yet",
                        systemImage: "checkmark.shield",
                        description: Text("Connection events, safe-mode changes, and management writes appear here.")
                    )
                } else {
                    Table(filteredActivityEntries) {
                        TableColumn("Time") { entry in
                            Text(entry.timestamp, style: .time)
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                        .width(min: 80, ideal: 95, max: 120)

                        TableColumn("Activity") { entry in
                            HStack(spacing: 8) {
                                Circle()
                                    .fill(entry.severity == .critical ? .red : (entry.severity == .warning ? .orange : .green))
                                    .frame(width: 7, height: 7)
                                Text(entry.message)
                                    .font(.subheadline)
                                    .textSelection(.enabled)
                            }
                        }
                    }
                }
            }
        }
        .fileExporter(
            isPresented: $showExporter,
            document: LogExportDocument(text: exportedText),
            contentType: .plainText,
            defaultFilename: scope == .device ? "gort-device-events.log" : "gort-control-safety.log"
        ) { _ in }
    }
}

/// Glowing vertical pill LED echoing the event severity indicator in OEM Dashboard.
private struct EventSeverityLED: View {
    let severity: UserEventSeverity

    var color: Color {
        switch severity {
        case .green: return Color(red: 0.25, green: 0.88, blue: 0.24)
        case .yellow: return Color(red: 0.98, green: 0.78, blue: 0.14)
        case .red: return Color(red: 0.96, green: 0.24, blue: 0.20)
        }
    }

    var body: some View {
        Capsule(style: .continuous)
            .fill(color)
            .frame(width: 5, height: 13)
            .shadow(color: color.opacity(0.65), radius: 3)
            .help(severity == .green ? "Info" : (severity == .yellow ? "Warning" : "Critical"))
    }
}

/// Renders one parsed record from the device's User Event Log in compact cards.
private struct UserEventRecordRow: View {
    let record: UserEventRecord
    var compact: Bool = false

    static func severityColor(for record: UserEventRecord) -> Color {
        switch record.severity {
        case .green: return .green
        case .yellow: return .orange
        case .red: return .red
        }
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            EventSeverityLED(severity: record.severity)
                .alignmentGuide(.firstTextBaseline) { d in d[VerticalAlignment.center] }

            if !record.displayTimestamp.isEmpty {
                Text(record.displayTimestamp)
                    .font((compact ? Font.caption2 : Font.caption).monospacedDigit())
                    .foregroundStyle(.secondary)
                    .frame(minWidth: compact ? 142 : 165, alignment: .leading)
            }

            Text(record.message)
                .font(compact ? .caption : .subheadline)
                .lineLimit(compact ? 2 : nil)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)

            Spacer(minLength: 0)
        }
    }
}

// MARK: - Shared Key-Value Rows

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
