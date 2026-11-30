//
//  DroboDashboardViews.swift
//  DroboControl
//
//  Detail panels for Capacity & Protection, Drive Bay Inspector, iSCSI Volumes,
//  Dual-Port Network & Settings, and Connection / Read-Only Safe Mode controls.
//

import SwiftUI
import ServiceManagement
import DroboKit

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
    @State private var selectedBayID: Int?

    private var defaultBayID: Int {
        snapshot.bays.first(where: { $0.led == .redFlash || $0.led == .red || $0.led == .yellow || $0.led == .yellowGreenFlash })?.id ?? 0
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HealthBannerCard(snapshot: snapshot, store: store)

                B810iChassisCard(
                    snapshot: snapshot,
                    selectedBayID: Binding(
                        get: { selectedBayID ?? defaultBayID },
                        set: { selectedBayID = $0 }
                    )
                )

                HStack(alignment: .top, spacing: 18) {
                    CapacityRingCard(snapshot: snapshot)
                        .frame(maxWidth: .infinity)

                    let activeID = selectedBayID ?? defaultBayID
                    if let bay = snapshot.bays.first(where: { $0.id == activeID }) ?? snapshot.bays.first {
                        BayInspectorCard(bay: bay)
                            .frame(maxWidth: .infinity)
                    }
                }

                SystemTelemetryCard(snapshot: snapshot)
            }
            .padding(24)
        }
    }
}

/// B810i extended telemetry pages: 0x33 ESASystemInfo (uptime/counters),
/// 0x34 ESASystemPerformance (metric blob / extended value), 0x80
/// ESAEventMessages (device event history). Older firmware generations don't
/// serve these pages — the card hides itself entirely when none are present.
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
        switch (d, h) {
        case (let d, _) where d > 0: return "\(d)d \(h)h \(m)m \(s)s"
        case (0, let h) where h > 0: return "\(h)h \(m)m \(s)s"
        default: return "\(m)m \(s)s"
        }
    }

    var body: some View {
        if hasContent {
            VStack(alignment: .leading, spacing: 14) {
                Label("System Telemetry", systemImage: "gauge.with.dots.needle.67percent")
                    .font(.headline)

                if let info = snapshot.systemInfo {
                    Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 9) {
                        InspectorRow(key: "Uptime (0x33)", value: uptimeString(info.uptimeSeconds))
                        InspectorRow(key: "Counter 2", value: "\(info.counter2)", monospaced: true)
                        InspectorRow(key: "Counter 3", value: "\(info.counter3)", monospaced: true)
                    }
                }

                if let perf = snapshot.systemPerformance {
                    Divider()
                    Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 9) {
                        InspectorRow(key: "Metric Count (0x34)", value: "\(perf.metricCount)", monospaced: true)
                        if let a = perf.leadingUInt64 {
                            InspectorRow(key: "Metric Blob [0]", value: "\(a)", monospaced: true)
                        }
                        if let b = perf.trailingUInt64 {
                            InspectorRow(key: "Metric Blob [1]", value: "\(b)", monospaced: true)
                        }
                        InspectorRow(
                            key: "Extended Value",
                            value: "\(perf.extendedValue) (valid when count > 1)",
                            monospaced: perf.extendedValue > 0
                        )
                    }
                }

                if let page = snapshot.eventLog {
                    Divider()
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Device Event Log (0x80) — \(page.entries.count) entr\(page.entries.count == 1 ? "y" : "ies"), messageIndex \(page.messageIndex)")
                            .font(.caption)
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
            .padding(18)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
        }
    }
}

struct HealthBannerCard: View {
    let snapshot: DroboSnapshot
    let store: DroboMonitorStore

    private var tint: Color {
        switch snapshot.status.severity {
        case .healthy: return .green
        case .rebuilding: return .yellow
        case .warning: return .orange
        case .critical: return .red
        }
    }

    private var iconName: String {
        switch snapshot.status.severity {
        case .healthy: return "checkmark.seal.fill"
        case .rebuilding: return "arrow.triangle.2.circlepath.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .critical: return "xmark.octagon.fill"
        }
    }

    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: iconName)
                .font(.system(size: 28))
                .foregroundStyle(tint)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 8) {
                    Text(snapshot.status.overallLED.rawValue)
                        .font(.headline)
                    if snapshot.options2.dualDiskRedundancy {
                        Text("Dual-Disk Redundancy")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(.blue.opacity(0.16), in: Capsule())
                            .foregroundStyle(.blue)
                    }
                    if snapshot.bays.contains(where: { $0.diskKind == .ssd }) {
                        Text("SSD Data-Aware Tiering")
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(.cyan.opacity(0.16), in: Capsule())
                            .foregroundStyle(.cyan)
                    }
                }
                Text(snapshot.status.summaryMessage)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            if snapshot.status.statusFlags.contains(.relayoutInProgress) && snapshot.status.relayoutCount > 0 {
                VStack(alignment: .trailing, spacing: 2) {
                    Text("\(snapshot.status.relayoutCount) blocks left")
                        .font(.caption.monospacedDigit().weight(.semibold))
                    ProgressView()
                        .controlSize(.small)
                }
            }

            Button {
                Task { await store.identifyDrobo() }
            } label: {
                Label("Blink LEDs", systemImage: "light.beacon.max.fill")
            }
            .disabled(store.isReadOnlyLocked)
            .help(store.isReadOnlyLocked ? "Unlock Safe Mode in the toolbar to blink physical LEDs" : "Flash front-panel LEDs to identify unit")
        }
        .padding(16)
        .background(tint.opacity(0.09), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(tint.opacity(0.28), lineWidth: 1)
        )
    }
}

struct CapacityRingCard: View {
    let snapshot: DroboSnapshot

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label("Protected Storage Pool", systemImage: "chart.pie.fill")
                .font(.headline)

            HStack(spacing: 22) {
                ZStack {
                    Circle()
                        .stroke(Color.primary.opacity(0.08), lineWidth: 14)
                    Circle()
                        .trim(from: 0, to: snapshot.capacity.usedFraction)
                        .stroke(
                            AngularGradient(
                                colors: [DroboPalette.capacityBlue, .cyan, DroboPalette.capacityBlue],
                                center: .center
                            ),
                            style: StrokeStyle(lineWidth: 14, lineCap: .round)
                        )
                        .rotationEffect(.degrees(-90))
                    VStack(spacing: 2) {
                        Text(DroboFormat.percentage(snapshot.capacity.usedFraction))
                            .font(.system(.title3, design: .rounded, weight: .bold))
                        Text("USED")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(.secondary)
                    }
                }
                .frame(width: 112, height: 112)

                VStack(alignment: .leading, spacing: 10) {
                    MetricRow(label: "Used Protected", value: DroboFormat.bytes(snapshot.capacity.usedProtected), dot: DroboPalette.capacityBlue)
                    MetricRow(label: "Free Available", value: DroboFormat.bytes(snapshot.capacity.freeProtected), dot: .green)
                    MetricRow(label: "Total Usable Pool", value: DroboFormat.bytes(snapshot.capacity.totalProtected), dot: .primary.opacity(0.4))
                    MetricRow(label: "Protection & Overhead", value: DroboFormat.bytes(snapshot.capacity.totalUnprotected), dot: .purple)
                }
            }

            Divider()

            HStack {
                Text("Yellow Warning at \(Int(snapshot.options.yellowThresholdPercent))%")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Text("Red Critical at \(Int(snapshot.options.redThresholdPercent))%")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(18)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
    }
}

struct BayInspectorCard: View {
    let bay: ESADriveBay

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("Bay \(bay.id + 1) Inspector", systemImage: "hdd.fill")
                    .font(.headline)
                Spacer()
                Text(bay.led.rawValue)
                    .font(.caption.weight(.bold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(DroboPalette.ledColor(bay.led).opacity(0.18), in: Capsule())
                    .foregroundStyle(DroboPalette.ledColor(bay.led))
            }

            if bay.isPopulated {
                Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 9) {
                    InspectorRow(key: "Drive", value: bay.manufacturer.isEmpty ? bay.model : bay.manufacturer)
                    InspectorRow(key: "Media Tier", value: bay.diskKind == .ssd ? "SSD (Accelerator Tier)" : "3.5\" SATA HDD")
                    InspectorRow(key: "Raw Capacity", value: DroboFormat.bytes(bay.physicalCapacity))
                    InspectorRow(key: "Serial Number", value: bay.serialNumber.isEmpty ? "—" : bay.serialNumber, monospaced: true)
                    InspectorRow(key: "Firmware", value: bay.firmwareRevision.isEmpty ? "—" : bay.firmwareRevision, monospaced: true)
                    InspectorRow(key: "Temperature", value: bay.temperatureCelsius > 0 ? "\(bay.temperatureCelsius) °C" : "—")
                    if bay.diskKind == .ssd {
                        InspectorRow(key: "SSD Life Left", value: "\(bay.lifeRemainingPercent)%")
                    }
                    InspectorRow(key: "I/O Error Count", value: "\(bay.errorCount)")
                }
            } else {
                ContentUnavailableView(
                    "Bay \(bay.id + 1) Empty",
                    systemImage: "tray",
                    description: Text("Insert a 3.5\" SATA HDD or 2.5\" SATA SSD to expand protected capacity immediately.")
                )
                .frame(height: 155)
            }
        }
        .padding(18)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
    }
}

// MARK: - Volumes Section

struct VolumesListView: View {
    let snapshot: DroboSnapshot
    let store: DroboMonitorStore

    @State private var showAddForm = false
    @State private var confirmDeleteLUN: UInt8?
    @State private var showRenameForm = false
    @State private var renameTarget: ESALUNVolume?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Thin-Provisioned iSCSI Volumes")
                            .font(.title3.weight(.semibold))
                        Text("iSCSI initiator login & multipathing are handled by ATTO XtendSAN (`xtendsancli`). Manage volume sizes, names, and initiator mode here.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if store.isReadOnlyLocked {
                        Label("Locked", systemImage: "lock.fill")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                            .help("Unlock Read-Only Safe Mode in the toolbar to add or remove volumes")
                    }
                }

                ForEach(snapshot.volumes) { vol in
                    VolumeCard(
                        snapshot: snapshot,
                        store: store,
                        volume: vol,
                        onRename: { renameTarget = vol; showRenameForm = true },
                        onDelete: { confirmDeleteLUN = vol.lunID }
                    )
                }
            }
            .padding(24)
        }
        .onAppear { confirmDeleteLUN = nil; renameTarget = nil }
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
                Task {
                    await store.deleteVolume(lunID: id)
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This removes the volume from the protected pool. Eject any mounted volume on macOS first. This cannot be undone.")
        }
        .sheet(isPresented: $showAddForm) {
            AddVolumeSheet(store: store)
        }
        .sheet(isPresented: $showRenameForm) {
            if let vol = renameTarget {
                RenameVolumeSheet(initialName: vol.name, lunID: vol.lunID, store: store)
            }
        }
        .disabled(store.isReadOnlyLocked && false)
    }

    private var targetVolumeName: String {
        if let target = snapshot.volumes.first(where: { $0.lunID == confirmDeleteLUN }),
           !target.name.isEmpty {
            return target.name
        }
        return "LUN \(confirmDeleteLUN ?? 0)"
    }
}

// MARK: - Volume Card

struct VolumeCard: View {
    let snapshot: DroboSnapshot
    let store: DroboMonitorStore
    let volume: ESALUNVolume
    let onRename: () -> Void
    let onDelete: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Image(systemName: "externaldrive.connected.to.line.below.fill")
                    .font(.title2)
                    .foregroundStyle(DroboPalette.capacityBlue)
                VStack(alignment: .leading, spacing: 2) {
                    Text(volume.name.isEmpty ? "LUN \(volume.lunID)" : volume.name)
                        .font(.headline)
                    Text("LUN \(volume.lunID)  •  Unique ID \(volume.uniqueID)  •  \(DroboFormat.exactTerabytes(volume.maxCapacityBytes))")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Text("Single Initiator")
                    .font(.caption.weight(.medium))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(.secondary.opacity(0.12), in: Capsule())
            }

            if !volume.connectedInitiators.isEmpty {
                HStack(alignment: .top) {
                    Text("Initiator\(volume.connectedInitiators.count == 1 ? "" : "s"):")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(volume.connectedInitiators, id: \.self) { initiator in
                            Text(initiator)
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                        }
                    }
                    Spacer()
                }
            }

            if !volume.iSCSITargetName.isEmpty {
                HStack {
                    Text("Target IQN:")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Text(volume.iSCSITargetName)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                    Spacer()
                    Menu {
                        Toggle("Restrict to Single Initiator", isOn: .constant(false))
                        Toggle("Allow Clustered Multi-Host", isOn: .constant(false))
                    } label: {
                        Image(systemName: "lock")
                            .font(.caption)
                    }
                    .disabled(store.isReadOnlyLocked)
                    .help("Enforce single-initiator access (recommended) or allow clustered multi-host access")
                }
            }

            HStack {
                if store.isReadOnlyLocked {
                    Label("Safe Mode — write actions disabled", systemImage: "lock.fill")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    onRename()
                } label: {
                    Label("Rename", systemImage: "pencil.line")
                }
                .disabled(store.isReadOnlyLocked)

                Button(role: .destructive) {
                    onDelete()
                } label: {
                    Label("Delete", systemImage: "trash")
                }
                .disabled(store.isReadOnlyLocked)
            }
            .font(.caption)
        }
        .padding(18)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
    }
}

// MARK: - Add Volume Sheet

struct AddVolumeSheet: View {
    @Environment(\.dismiss) private var dismiss
    let store: DroboMonitorStore

    @State private var name = ""
    @State private var sizeTB: Double = 4

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 4) {
                Text("New iSCSI Volume")
                    .font(.title3.weight(.semibold))
                Text("Adds a thin-provisioned volume of the chosen maximum size. The extra protected-pool capacity is reserved immediately.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            TextField("Volume Name", text: $name)
                .textFieldStyle(.roundedBorder)

            VStack(alignment: .leading, spacing: 4) {
                Text("Maximum Size: \(DroboFormat.exactTerabytes(UInt64(sizeTB * 1_000_000_000_000)))")
                    .font(.subheadline)
                Slider(value: $sizeTB, in: 1...56, step: 1)
                    .controlSize(.large)
            }

            HStack {
                Button("Cancel") { dismiss() }
                    .disabled(store.isReadOnlyLocked)
                Spacer()
                Button {
                    dismiss()
                    Task {
                        await store.addVolume(name: name, maxCapacityBytes: UInt64(sizeTB * 1_000_000_000_000))
                    }
                } label: {
                    Label("Add Volume", systemImage: "plus.circle.fill")
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isReadOnlyLocked || name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
            Spacer()
        }
        .padding(24)
        .frame(minWidth: 420, minHeight: 320)
    }
}

// MARK: - Rename Volume Sheet

struct RenameVolumeSheet: View {
    @Environment(\.dismiss) private var dismiss
    let initialName: String
    let lunID: UInt8
    let store: DroboMonitorStore

    @State private var name: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text("Rename Volume LUN \(lunID)")
                .font(.title3.weight(.semibold))

            TextField("Volume Name", text: $name)
                .textFieldStyle(.roundedBorder)
                .onAppear { name = initialName }

            HStack {
                Button("Cancel") { dismiss() }
                    .disabled(store.isReadOnlyLocked)
                Spacer()
                Button {
                    dismiss()
                    Task {
                        await store.renameVolume(lunID: lunID, to: name)
                    }
                } label: {
                    Label("Save", systemImage: "checkmark")
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isReadOnlyLocked || name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
            Spacer()
        }
        .padding(24)
        .frame(minWidth: 420, minHeight: 240)
    }
}

// MARK: - Network & Device Settings Section

struct NetworkAndSettingsView: View {
    let snapshot: DroboSnapshot
    let store: DroboMonitorStore
    @State private var editedName: String = ""
    @State private var brightness: Double = 7
    @State private var menuHelperEnabled: Bool = false
    @State private var helperStatusText: String = ""
    @State private var confirmStandby = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                // Network Interfaces
                VStack(alignment: .leading, spacing: 12) {
                    Label("B810i Ethernet & iSCSI Portals", systemImage: "network")
                        .font(.headline)

                    HStack(spacing: 16) {
                        ForEach(snapshot.networkInterfaces.prefix(2)) { iface in
                            VStack(alignment: .leading, spacing: 8) {
                                HStack {
                                    Text(iface.macOrName.isEmpty ? "Ethernet Port \(iface.id + 1)" : iface.macOrName)
                                        .font(.subheadline.weight(.semibold))
                                    Spacer()
                                    Text("MTU \(iface.mtu)")
                                        .font(.caption2.monospaced().weight(.bold))
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 2)
                                        .background(.green.opacity(0.15), in: Capsule())
                                        .foregroundStyle(.green)
                                }
                                InspectorRow(key: "IPv4 Address", value: iface.ipAddress, monospaced: true)
                                InspectorRow(key: "Subnet Mask", value: iface.subnetMask, monospaced: true)
                                InspectorRow(key: "Gateway", value: iface.gateway, monospaced: true)
                            }
                            .padding(14)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(.background.opacity(0.5), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        }
                    }
                }
                .padding(18)
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))

                // Menu-Bar Helper Registration
                VStack(alignment: .leading, spacing: 10) {
                    Label("Menu-Bar Health Monitor", systemImage: "menubar.rectangle")
                        .font(.headline)
                    Text("Keeps a lightweight status icon in your macOS menu bar and sends instant notifications if a drive fails, rebuild starts, or free space runs low.")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)

                    HStack {
                        Toggle("Keep DroboMenuHelper active at Login", isOn: $menuHelperEnabled)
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
                .padding(18)
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))

                // Non-Destructive Device Controls (Gated by Safe Mode)
                VStack(alignment: .leading, spacing: 14) {
                    HStack {
                        Label("Chassis Controls", systemImage: "slider.horizontal.3")
                            .font(.headline)
                        Spacer()
                        if store.isReadOnlyLocked {
                            Label("Locked by Read-Only Safe Mode", systemImage: "lock.fill")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                        }
                    }

                    HStack(spacing: 12) {
                        TextField("Drobo Name", text: $editedName)
                            .textFieldStyle(.roundedBorder)
                            .frame(maxWidth: 260)
                        Button("Rename") {
                            Task { await store.renameDevice(editedName) }
                        }
                        .disabled(store.isReadOnlyLocked || editedName.trimmingCharacters(in: .whitespaces).isEmpty)
                    }

                    HStack(spacing: 14) {
                        Text("Bezel LED Brightness (\(Int(brightness))/10)")
                            .font(.subheadline)
                        Slider(value: $brightness, in: 1...10, step: 1)
                            .frame(maxWidth: 220)
                            .disabled(store.isReadOnlyLocked)
                        Button("Apply") {
                            Task { await store.updateLEDBrightness(UInt16(brightness)) }
                        }
                        .disabled(store.isReadOnlyLocked)
                    }

                    Divider()

                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Safe Standby")
                                .font(.subheadline.weight(.medium))
                            Text("Unmount all iSCSI volumes in Finder / Disk Utility before putting the B810i into standby.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(role: .destructive) {
                            confirmStandby = true
                        } label: {
                            Label("Standby Drobo…", systemImage: "power")
                        }
                        .disabled(store.isReadOnlyLocked)
                    }
                }
                .padding(18)
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
            }
            .padding(24)
        }
        .onAppear {
            editedName = snapshot.settings.name
            brightness = Double(snapshot.ledDimLevel)
        }
        .confirmationDialog("Put \(snapshot.settings.name) into Standby?", isPresented: $confirmStandby) {
            Button("Put Into Standby", role: .destructive) {
                Task { await store.putIntoStandby() }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Make sure all mounted Drobo volumes are ejected on macOS first.")
        }
    }

    private func updateLoginItem(enabled: Bool) {
        let service = SMAppService.loginItem(identifier: "com.droboctl.DroboMenuHelper")
        do {
            if enabled {
                try service.register()
                helperStatusText = "Registered with macOS Login Items"
            } else {
                try service.unregister()
                helperStatusText = "Removed from Login Items"
            }
        } catch {
            helperStatusText = "Note: Embed DroboMenuHelper in Release archive to register Login Item"
        }
    }
}

// MARK: - Activity & Safety Audit Log

struct ActivityLogView: View {
    let store: DroboMonitorStore

    var body: some View {
        List(store.activityLog) { entry in
            HStack(spacing: 12) {
                Circle()
                    .fill(entry.severity == .critical ? .red : (entry.severity == .warning ? .orange : .green))
                    .frame(width: 8, height: 8)
                Text(entry.timestamp, style: .time)
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                Text(entry.message)
                    .font(.subheadline)
            }
            .padding(.vertical, 3)
        }
    }
}

// MARK: - Small Reusable Rows

private struct MetricRow: View {
    let label: String
    let value: String
    let dot: Color

    var body: some View {
        HStack(spacing: 8) {
            Circle()
                .fill(dot)
                .frame(width: 8, height: 8)
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(.subheadline.monospacedDigit().weight(.semibold))
        }
    }
}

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
