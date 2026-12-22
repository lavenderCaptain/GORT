//
//  ContentView.swift
//  GortControl
//
//  Main NavigationSplitView shell for GortControl:
//  - Clean sidebar navigation across Status, Capacity, Volumes, Events, and Settings & Tools.
//  - All Arrays device switcher with SIM/LIVE badges and compact Scan/Connect actions.
//  - Live miniature B810i front-panel thumbnail in the sidebar footer (inspired by
//    classic storage dashboard layouts).
//  - Dismissible error banner in the detail area so command/poll failures are never silent.
//  - Liquid Glass toolbar grouping with Safe Mode lock and Refresh progress feedback.
//

import SwiftUI
import GortKit

struct ContentView: View {
    @Bindable var store: GortMonitorStore
    @Binding var selectedSection: SidebarSection?
    @State private var showingConnectSheet = false
    @State private var hostInput = ""

    init(store: GortMonitorStore, selectedSection: Binding<SidebarSection?> = .constant(.overview)) {
        self.store = store
        self._selectedSection = selectedSection
    }

    var body: some View {
        NavigationSplitView {
            List(selection: $selectedSection) {
                Section("GORT Control") {
                    ForEach(SidebarSection.allCases) { item in
                        Label(item.rawValue, systemImage: item.icon)
                            .tag(item)
                    }
                }

                Section {
                    if store.discovered.isEmpty {
                        Text("No devices discovered yet")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(store.discovered) { hit in
                            DeviceSidebarRow(hit: hit, store: store)
                        }
                    }
                } header: {
                    HStack {
                        Text("All Arrays (\(store.discovered.count))")
                        Spacer()
                        Button {
                            Task { await store.scanNetwork() }
                        } label: {
                            Image(systemName: store.isScanning ? "antenna.radiowaves.left.and.right" : "arrow.trianglehead.2.clockwise")
                                .font(.caption)
                        }
                        .buttonStyle(.borderless)
                        .disabled(store.isScanning)
                        .help("Scan local network for B810i units")

                        Button {
                            hostInput = store.savedHostAddress.isEmpty ? "127.0.0.1" : store.savedHostAddress
                            showingConnectSheet = true
                        } label: {
                            Image(systemName: "plus.circle")
                                .font(.caption)
                        }
                        .buttonStyle(.borderless)
                        .help("Connect by IP address…")
                    }
                }
            }
            .listStyle(.sidebar)
            .safeAreaInset(edge: .bottom, spacing: 0) {
                // Bottom sidebar panel: live miniature B810i bezel + utility controls
                VStack(spacing: 10) {
                    if let snap = store.snapshot {
                        Divider()
                            .padding(.horizontal, 4)
                        MiniChassisPreview(snapshot: snap)
                    }

                    HStack(spacing: 8) {
                        if store.isConnected {
                            Button(role: .destructive) {
                                Task { await store.disconnect() }
                            } label: {
                                Label("Disconnect", systemImage: "eject")
                                    .font(.caption)
                            }
                            .buttonStyle(.borderless)
                            .foregroundStyle(.secondary)
                        }

                        Spacer()

                        Menu {
                            Toggle(isOn: Binding(
                                get: { store.demoModeEnabled },
                                set: { newValue in Task { await store.setDemoMode(newValue) } }
                            )) {
                                Label("Offline Demo Scenarios", systemImage: "sparkles.tv")
                            }
                            if store.demoModeEnabled {
                                Divider()
                                ForEach(SimulatedB810iTransport.Scenario.allCases, id: \.self) { sc in
                                    Button(sc.rawValue) {
                                        Task { await store.switchToSimulation(sc) }
                                    }
                                }
                            }
                        } label: {
                            Image(systemName: store.demoModeEnabled ? "sparkles.tv.fill" : "sparkles.tv")
                                .font(.caption)
                                .foregroundStyle(store.demoModeEnabled ? Color.accentColor : .secondary)
                        }
                        .menuStyle(.borderlessButton)
                        .fixedSize()
                        .help("Offline Demo / Simulator Scenarios")
                    }
                }
                .padding(.horizontal, 14)
                .padding(.bottom, 14)
                .padding(.top, 6)
            }
            .navigationSplitViewColumnWidth(min: 228, ideal: 250, max: 295)
        } detail: {
            VStack(spacing: 0) {
                if store.snapshot != nil, let errorMessage = store.lastError {
                    ConnectedErrorBanner(
                        message: errorMessage,
                        onRetry: { Task { await store.refreshNow() } },
                        onDismiss: { store.dismissLastError() }
                    )
                    .padding(.horizontal, 22)
                    .padding(.top, 12)
                }

                Group {
                    if let snap = store.snapshot {
                        switch selectedSection ?? .overview {
                        case .overview:
                            OverviewDashboardView(
                                snapshot: snap,
                                store: store,
                                onOpenLog: { selectedSection = .activity },
                                onOpenCapacity: { selectedSection = .capacity }
                            )
                        case .capacity:
                            CapacityDashboardView(snapshot: snap, store: store)
                        case .volumes:
                            VolumesListView(snapshot: snap, store: store)
                        case .activity:
                            EventLogSectionView(store: store)
                        case .network:
                            NetworkAndSettingsView(snapshot: snap, store: store)
                        }
                    } else if store.isDiscovering {
                        ContentUnavailableView {
                            Label("Searching for Storage Arrays", systemImage: "magnifyingglass")
                        } description: {
                            Text("Scanning your local network for B810i units and simulators…")
                        } actions: {
                            Button("Connect by IP…") {
                                hostInput = store.savedHostAddress.isEmpty ? "127.0.0.1" : store.savedHostAddress
                                showingConnectSheet = true
                            }
                        }
                    } else {
                        UnconnectedDeviceChooserView(
                            store: store,
                            onEnterHost: {
                                hostInput = store.savedHostAddress.isEmpty ? "127.0.0.1" : store.savedHostAddress
                                showingConnectSheet = true
                            }
                        )
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .navigationTitle(store.snapshot?.settings.name ?? "GORT Control")
            .navigationSubtitle(subtitleText)
            .toolbar {
                if store.isConnectedToSimulatorProcess {
                    ToolbarItem(placement: .primaryAction) {
                        Menu {
                            Button("Start Rebuild Simulation") {
                                Task { await store.sendSimControl("/status/rebuild") }
                            }
                            Button("Trigger Low-Space Warning") {
                                Task { await store.sendSimControl("/status/lowspace") }
                            }
                            Divider()
                            Button("Restore All Healthy") {
                                Task { await store.sendSimControl("/status/healthy") }
                            }
                        } label: {
                            Label("Sim Lab", systemImage: "flask")
                        }
                        .help("Inject faults or restore health on the running simulator process")
                    }
                    ToolbarSpacer(.fixed, placement: .primaryAction)
                } else if store.isSimulated {
                    ToolbarItem(placement: .primaryAction) {
                        Menu {
                            ForEach(SimulatedB810iTransport.Scenario.allCases, id: \.self) { sc in
                                Button {
                                    Task { await store.switchToSimulation(sc) }
                                } label: {
                                    HStack {
                                        Text(sc.rawValue)
                                        if store.currentScenario == sc {
                                            Image(systemName: "checkmark")
                                        }
                                    }
                                }
                            }
                        } label: {
                            Label(store.currentScenario.rawValue, systemImage: "sparkles.tv")
                        }
                    }
                    ToolbarSpacer(.fixed, placement: .primaryAction)
                }

                ToolbarItem(placement: .primaryAction) {
                    Button {
                        Task { await store.setReadOnlySafeMode(!store.isReadOnlyLocked) }
                    } label: {
                        Label(
                            store.isReadOnlyLocked ? "Safe Mode" : "Writes Unlocked",
                            systemImage: store.isReadOnlyLocked ? "lock.shield.fill" : "lock.open.fill"
                        )
                    }
                    .tint(store.isReadOnlyLocked ? .green : .orange)
                    .help(store.isReadOnlyLocked
                          ? "Safe Mode is ON — writes are blocked. Click to unlock management writes for this session."
                          : "Writes are UNLOCKED for this session. Click to re-engage Read-Only Safe Mode.")
                }

                ToolbarSpacer(.fixed, placement: .primaryAction)

                ToolbarItem(placement: .primaryAction) {
                    Button {
                        Task { await store.refreshNow() }
                    } label: {
                        if store.isPolling {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Label("Refresh", systemImage: "arrow.clockwise")
                        }
                    }
                    .disabled(store.isPolling || !store.isConnected)
                    .help("Refresh snapshot (⌘R)")
                }
            }
        }
        .frame(minWidth: 960, minHeight: 640)
        .task {
            if store.mode == .unconnected && store.snapshot == nil {
                await store.discoverAndConnect()
            }
        }
        .sheet(isPresented: $showingConnectSheet) {
            ConnectByIPSheet(
                store: store,
                hostInput: $hostInput,
                isPresented: $showingConnectSheet
            )
        }
    }

    private var subtitleText: String {
        if store.isSimulated {
            return "Offline Demo Scenario"
        }
        let active = store.activeHostAddress
        let portSuffix: String = {
            guard let p = store.activePort, p != GortProtocol.managementPort else { return "" }
            return ":\(p)"
        }()
        if store.isConnectedToSimulatorProcess, let snap = store.snapshot {
            let hostLabel = active.isEmpty ? snap.host : "\(active)\(portSuffix)"
            return "GORT Sim · \(snap.serialNumber) · \(hostLabel)"
        }
        if store.isConnected, let snap = store.snapshot {
            let primary = active.isEmpty ? snap.host : "\(active)\(portSuffix)"
            let alts = store.connectedAlternateAddresses
            let ipSummary = alts.isEmpty
                ? primary
                : "\(primary) (secondary: \(alts.joined(separator: ", ")))"
            return "B810i · \(snap.serialNumber) · \(ipSummary)"
        }
        return "Read-Only Safe Mode"
    }
}

// MARK: - Dismissible Error Banner (Shown While Connected)

private struct ConnectedErrorBanner: View {
    let message: String
    let onRetry: () -> Void
    let onDismiss: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
            Text(message)
                .font(.caption.weight(.medium))
                .lineLimit(2)
            Spacer()
            Button("Retry", action: onRetry)
                .controlSize(.small)
            Button {
                onDismiss()
            } label: {
                Image(systemName: "xmark")
                    .font(.caption.weight(.semibold))
            }
            .buttonStyle(.borderless)
            .help("Dismiss")
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 9)
        .background(Color.orange.opacity(0.10), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Color.orange.opacity(0.28), lineWidth: 1)
        )
    }
}

// MARK: - Sidebar Device Row

private struct DeviceSidebarRow: View {
    let hit: GortDiscovery.DiscoveryHit
    let store: GortMonitorStore

    @State private var isHovered = false

    private var isSim: Bool {
        GortDiscovery.isSimulatorSerial(hit.serialOrName)
    }

    private var isActive: Bool {
        guard store.isConnected, !store.isSimulated else { return false }
        let active = store.activeHostAddress
        guard !active.isEmpty else { return false }
        if let connectedSerial = store.snapshot?.serialNumber,
           !connectedSerial.isEmpty,
           !hit.serialOrName.isEmpty {
            return connectedSerial.caseInsensitiveCompare(hit.serialOrName) == .orderedSame
        }
        return active == hit.sourceAddress || hit.alternateAddresses.contains(active)
    }

    private var displayTitle: String {
        if !hit.deviceName.isEmpty {
            return hit.deviceName
        }
        return isSim ? "B810i Sim" : "B810i"
    }

    private var addressSummary: String {
        if hit.alternateAddresses.isEmpty {
            return hit.sourceAddress
        }
        let primaryParts = hit.sourceAddress.split(separator: ".")
        if primaryParts.count == 4 {
            let prefix = primaryParts.prefix(3).joined(separator: ".") + "."
            let compactAlts = hit.alternateAddresses.map { alt -> String in
                if alt.hasPrefix(prefix) {
                    return "." + String(alt.dropFirst(prefix.count))
                }
                return alt
            }
            if compactAlts.count <= 2 {
                return "\(hit.sourceAddress), \(compactAlts.joined(separator: ", "))"
            }
        }
        return "\(hit.sourceAddress) (+\(hit.alternateAddresses.count) IPs)"
    }

    var body: some View {
        Button {
            Task { await store.connectToDiscovered(hit) }
        } label: {
            HStack(spacing: 8) {
                Image(systemName: isSim ? "desktopcomputer" : "externaldrive.connected.to.line.below")
                    .font(.body)
                    .foregroundStyle(isActive ? Color.accentColor : (isSim ? .blue : .orange))
                    .frame(width: 18)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 5) {
                        Text(displayTitle)
                            .font(.subheadline.weight(isActive ? .semibold : .medium))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                        Text(isSim ? "SIM" : "LIVE")
                            .font(.system(size: 9, weight: .bold))
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background((isSim ? Color.blue : Color.orange).opacity(0.15), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                            .foregroundStyle(isSim ? .blue : .orange)
                    }
                    Text(addressSummary)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                    if !hit.serialOrName.isEmpty {
                        Text(hit.serialOrName)
                            .font(.caption2.monospaced())
                            .foregroundStyle(.tertiary)
                            .lineLimit(1)
                    }
                }

                Spacer(minLength: 4)

                if isActive {
                    Circle()
                        .fill(.green)
                        .frame(width: 7, height: 7)
                }
            }
            .padding(.vertical, 3)
            .padding(.horizontal, 4)
            .background(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(isActive ? Color.accentColor.opacity(0.10) : (isHovered ? Color.primary.opacity(0.05) : .clear))
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { isHovered = $0 }
        .contextMenu {
            Button("Connect via \(hit.sourceAddress)") {
                Task { await store.connectToLiveHost(hit.sourceAddress) }
            }
            ForEach(hit.alternateAddresses, id: \.self) { alt in
                Button("Connect via \(alt)") {
                    Task { await store.connectToLiveHost(alt) }
                }
            }
            Divider()
            Button("Remove from List", role: .destructive) {
                store.removeDiscovered(hit)
            }
        }
        .help("Connect to \(displayTitle) (\(hit.serialOrName)) at \(([hit.sourceAddress] + hit.alternateAddresses).joined(separator: ", ")) (Read-Only Safe Mode)")
    }
}

// MARK: - Unconnected Device Chooser

private struct UnconnectedDeviceChooserView: View {
    let store: GortMonitorStore
    let onEnterHost: () -> Void

    var body: some View {
        VStack(spacing: 22) {
            ContentUnavailableView {
                Label("No Array Connected", systemImage: "externaldrive.badge.questionmark")
            } description: {
                Text(store.lastError ?? "Select a discovered device below or enter a host IP.")
            } actions: {
                Button("Scan Network") {
                    Task { await store.discoverAndConnect() }
                }
                .buttonStyle(.borderedProminent)

                Button("Connect by IP…", action: onEnterHost)
            }

            if !store.discovered.isEmpty {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Available Devices")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.secondary)

                    ForEach(store.discovered) { hit in
                        let isSim = GortDiscovery.isSimulatorSerial(hit.serialOrName)
                        HStack(spacing: 12) {
                            Text(isSim ? "SIM" : "LIVE")
                                .font(.caption2.weight(.bold))
                                .padding(.horizontal, 7)
                                .padding(.vertical, 3)
                                .background((isSim ? Color.blue : Color.orange).opacity(0.16), in: RoundedRectangle(cornerRadius: 5, style: .continuous))
                                .foregroundStyle(isSim ? .blue : .orange)

                            VStack(alignment: .leading, spacing: 2) {
                                Text(hit.serialOrName.isEmpty ? "B810i" : hit.serialOrName)
                                    .font(.subheadline.monospaced().weight(.semibold))
                                Text(hit.sourceAddress)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                            }

                            Spacer()

                            Button("Connect") {
                                Task { await store.connectToDiscovered(hit) }
                            }
                            .buttonStyle(.borderedProminent)
                            .controlSize(.small)
                        }
                        .gortCard(padding: 12, cornerRadius: 10)
                    }
                }
                .frame(maxWidth: 520)
                .padding(.horizontal)
            }
        }
        .padding()
    }
}

// MARK: - Connect By IP Sheet

private struct ConnectByIPSheet: View {
    let store: GortMonitorStore
    @Binding var hostInput: String
    @Binding var isPresented: Bool

    @State private var isConnecting = false
    @State private var errorMessage: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Connect to B810i / Simulator")
                    .font(.headline)
                Text("Opens a management session on TCP 5001 with Read-Only Safe Mode enabled.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            TextField("Host IPv4 (e.g. 127.0.0.1 or 192.168.2.105)", text: $hostInput)
                .textFieldStyle(.roundedBorder)

            if !store.discovered.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Known Devices")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    ForEach(store.discovered) { hit in
                        let isSim = GortDiscovery.isSimulatorSerial(hit.serialOrName)
                        Button {
                            hostInput = hit.sourceAddress
                        } label: {
                            HStack(spacing: 8) {
                                Text(isSim ? "SIM" : "LIVE")
                                    .font(.system(size: 10, weight: .bold))
                                    .foregroundStyle(isSim ? .blue : .orange)
                                    .frame(width: 34, alignment: .leading)
                                Text(hit.sourceAddress)
                                    .font(.subheadline.monospaced())
                                Spacer()
                                Text(hit.serialOrName)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.vertical, 3)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(10)
                .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            }

            if let errorMessage {
                Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            HStack {
                Button(store.isScanning ? "Scanning…" : "Scan Network") {
                    Task { await store.scanNetwork() }
                }
                .disabled(store.isScanning || isConnecting)
                Spacer()
                if isConnecting {
                    ProgressView().controlSize(.small)
                }
                Button("Cancel", role: .cancel) {
                    isPresented = false
                }
                .keyboardShortcut(.cancelAction)
                .disabled(isConnecting)
                Button("Connect") {
                    isConnecting = true
                    errorMessage = nil
                    Task {
                        await store.connectToLiveHost(hostInput)
                        isConnecting = false
                        if store.snapshot != nil {
                            isPresented = false
                        } else {
                            errorMessage = store.lastError ?? "Could not reach \(hostInput)."
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(isConnecting || hostInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(22)
        .frame(width: 440)
    }
}

#Preview("Healthy B810i") {
    @Previewable @State var section: SidebarSection? = .overview
    let store = GortMonitorStore(initialMode: .simulated(.healthy), preloadedSnapshot: .preview(.healthy))
    ContentView(store: store, selectedSection: $section)
        .frame(width: 1020, height: 680)
}

#Preview("Drive Failed Alert") {
    @Previewable @State var section: SidebarSection? = .overview
    let store = GortMonitorStore(initialMode: .simulated(.driveFailedCritical), preloadedSnapshot: .preview(.driveFailedCritical))
    ContentView(store: store, selectedSection: $section)
        .frame(width: 1020, height: 680)
}
