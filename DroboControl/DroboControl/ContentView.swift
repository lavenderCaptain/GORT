//
//  ContentView.swift
//  DroboControl
//
//  Main NavigationSplitView shell for DroboControl:
//  - Sidebar navigation across Overview & Bays, iSCSI Volumes, Network & Settings,
//    and Event & Safety Log.
//  - Persistent Discovered Devices switcher showing both DroboSim instances and
//    real B810i hardware (never losing live hardware when switching to DroboSim).
//  - Read-Only Safe Mode lock in the toolbar to protect live hardware from
//    accidental MODE SELECT / Data-Out writes.
//

import SwiftUI
import DroboKit

struct ContentView: View {
    @Bindable var store: DroboMonitorStore
    @State private var selectedSection: SidebarSection? = .overview
    @State private var showingConnectSheet = false
    @State private var hostInput = ""

    init(store: DroboMonitorStore) {
        self.store = store
    }

    var body: some View {
        NavigationSplitView {
            List(selection: $selectedSection) {
                Section("Array") {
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

                    Button {
                        Task { await store.scanNetwork() }
                    } label: {
                        Label(
                            store.isScanning ? "Scanning Network…" : "Scan Network",
                            systemImage: "arrow.trianglehead.2.clockwise"
                        )
                    }
                    .disabled(store.isScanning)

                    Button {
                        hostInput = store.savedHostAddress.isEmpty ? "127.0.0.1" : store.savedHostAddress
                        showingConnectSheet = true
                    } label: {
                        Label("Connect by IP…", systemImage: "plus.circle")
                    }

                    if store.isConnected {
                        Button(role: .destructive) {
                            Task { await store.disconnect() }
                        } label: {
                            Label("Disconnect", systemImage: "eject")
                        }
                    }
                } header: {
                    Text("Devices")
                }

                Section("Simulator Mock") {
                    Toggle(isOn: Binding(
                        get: { store.demoModeEnabled },
                        set: { newValue in Task { await store.setDemoMode(newValue) } }
                    )) {
                        Label("In-App Scenarios", systemImage: "sparkles.tv")
                    }
                    .help("Optional offline mock scenarios (no network). Turn off to talk to DroboSim or real hardware.")
                }
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 220, ideal: 245, max: 290)
        } detail: {
            Group {
                if let snap = store.snapshot {
                    switch selectedSection ?? .overview {
                    case .overview:
                        OverviewDashboardView(snapshot: snap, store: store, onOpenLog: {
                            selectedSection = .activity
                        })
                    case .volumes:
                        VolumesListView(snapshot: snap, store: store)
                    case .network:
                        NetworkAndSettingsView(snapshot: snap, store: store)
                    case .activity:
                        EventLogSectionView(store: store)
                    }
                } else if store.isDiscovering {
                    ContentUnavailableView {
                        Label("Scanning for Drobo Devices", systemImage: "magnifyingglass")
                    } description: {
                        Text("Broadcasting UDP 5002 discovery probe and listening for 310-byte GORTMGMT callbacks…")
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
            .navigationTitle(store.snapshot?.settings.name ?? "DroboControl")
            .navigationSubtitle(subtitleText)
            .toolbar {
                ToolbarItemGroup(placement: .primaryAction) {
                    // Simulator fault-injection menu (shown only when connected to DroboSim or Mock Demo)
                    if store.isConnectedToSimulatorProcess {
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
                        .help("Inject faults or restore health on the running DroboSim process (TCP 5080)")
                    } else if store.isSimulated {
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

                    // Read-Only Safe Mode lock button (guards all 0x55 MODE SELECT & Data-Out 0xea commands)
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

                    Button {
                        Task { await store.refreshNow() }
                    } label: {
                        Label("Refresh", systemImage: "arrow.clockwise")
                    }
                    .disabled(store.isPolling || !store.isConnected)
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
            return "In-App Mock Scenario"
        }
        if store.isConnectedToSimulatorProcess, let snap = store.snapshot {
            return "DroboSim · \(snap.serialNumber) · \(store.savedHostAddress):5001"
        }
        if store.isConnected, let snap = store.snapshot {
            return "Live Hardware · \(snap.serialNumber) · \(store.savedHostAddress):5001"
        }
        return "Read-Only Safe Mode"
    }
}

// MARK: - Sidebar Device Row

/// Displays a single discovered or persisted Drobo target in the sidebar with
/// clear Simulator vs Live Hardware distinction and click-to-switch support.
private struct DeviceSidebarRow: View {
    let hit: DroboDiscovery.DiscoveryHit
    let store: DroboMonitorStore

    private var isSim: Bool {
        DroboDiscovery.isSimulatorSerial(hit.serialOrName)
    }

    private var isActive: Bool {
        store.isConnected && !store.isSimulated && store.savedHostAddress == hit.sourceAddress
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
                        Text(isSim ? "DroboSim" : "B810i")
                            .font(.subheadline.weight(isActive ? .semibold : .medium))
                            .foregroundStyle(.primary)
                        Text(isSim ? "SIM" : "LIVE")
                            .font(.system(size: 9, weight: .bold))
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background((isSim ? Color.blue : Color.orange).opacity(0.15), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                            .foregroundStyle(isSim ? .blue : .orange)
                    }
                    Text("\(hit.sourceAddress) · \(hit.serialOrName.isEmpty ? "Unknown SN" : hit.serialOrName)")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Spacer(minLength: 4)

                if isActive {
                    Circle()
                        .fill(.green)
                        .frame(width: 7, height: 7)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("Connect to \(hit.serialOrName) at \(hit.sourceAddress):5001 (Read-Only Safe Mode)")
    }
}

// MARK: - Unconnected Device Chooser

private struct UnconnectedDeviceChooserView: View {
    let store: DroboMonitorStore
    let onEnterHost: () -> Void

    var body: some View {
        VStack(spacing: 22) {
            ContentUnavailableView {
                Label("No Drobo Connected", systemImage: "externaldrive.badge.questionmark")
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
                        let isSim = DroboDiscovery.isSimulatorSerial(hit.serialOrName)
                        HStack(spacing: 12) {
                            Text(isSim ? "SIM" : "LIVE")
                                .font(.caption2.weight(.bold))
                                .padding(.horizontal, 7)
                                .padding(.vertical, 3)
                                .background((isSim ? Color.blue : Color.orange).opacity(0.16), in: RoundedRectangle(cornerRadius: 5, style: .continuous))
                                .foregroundStyle(isSim ? .blue : .orange)

                            VStack(alignment: .leading, spacing: 2) {
                                Text(hit.serialOrName.isEmpty ? "Drobo B810i" : hit.serialOrName)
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
                        .droboCard(padding: 12, cornerRadius: 10)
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
    let store: DroboMonitorStore
    @Binding var hostInput: String
    @Binding var isPresented: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Connect to Drobo B810i / DroboSim")
                    .font(.headline)
                Text("Opens a GORTMGMT TCP 5001 session with Read-Only Safe Mode enabled.")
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
                        let isSim = DroboDiscovery.isSimulatorSerial(hit.serialOrName)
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

            HStack {
                Button(store.isScanning ? "Scanning…" : "Scan Network") {
                    Task { await store.scanNetwork() }
                }
                .disabled(store.isScanning)
                Spacer()
                Button("Cancel", role: .cancel) {
                    isPresented = false
                }
                Button("Connect") {
                    isPresented = false
                    Task { await store.connectToLiveHost(hostInput) }
                }
                .buttonStyle(.borderedProminent)
                .disabled(hostInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(22)
        .frame(width: 440)
    }
}

#Preview("Healthy B810i") {
    let store = DroboMonitorStore(initialMode: .simulated(.healthy), preloadedSnapshot: .preview(.healthy))
    ContentView(store: store)
        .frame(width: 980, height: 680)
}

#Preview("Drive Failed Alert") {
    let store = DroboMonitorStore(initialMode: .simulated(.driveFailedCritical), preloadedSnapshot: .preview(.driveFailedCritical))
    ContentView(store: store)
        .frame(width: 980, height: 680)
}
