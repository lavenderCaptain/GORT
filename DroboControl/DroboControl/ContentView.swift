//
//  ContentView.swift
//  DroboControl
//
//  Main NavigationSplitView shell: real-hardware-first (UDP 5002 discovery +
//  TCP 5001 read-only probe on launch), opt-in Demo Mode toggle for the
//  simulator scenario picker, Read-Only Safe Mode lock, connection sheet, Previews.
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
                Section("B810i Array") {
                    ForEach(SidebarSection.allCases) { item in
                        Label(item.rawValue, systemImage: item.icon)
                            .tag(item)
                    }
                }

                Section("Connection Source") {
                    if store.isSimulated {
                        Label("Simulator (Demo)", systemImage: "cpu")
                            .foregroundStyle(.orange)
                            .font(.caption)
                    } else if store.isConnected {
                        Label(store.savedHostAddress, systemImage: "bolt.horizontal.circle.fill")
                            .foregroundStyle(.green)
                            .font(.caption.monospaced())
                    } else {
                        Label("Not Connected", systemImage: "externaldrive.badge.questionmark")
                            .foregroundStyle(.secondary)
                            .font(.caption)
                    }
                    Button {
                        hostInput = store.savedHostAddress
                        showingConnectSheet = true
                    } label: {
                        Label("Connect to B810i…", systemImage: "antenna.radiowaves.left.and.right")
                    }
                    .buttonStyle(.link)
                    Button {
                        Task { await store.scanNetwork() }
                    } label: {
                        Label(store.isScanning ? "Scanning network…" : "Scan Network…", systemImage: "magnifyingglass.circle")
                    }
                    .buttonStyle(.link)
                    .disabled(store.isScanning)
                    if !store.discovered.isEmpty {
                        ForEach(store.discovered) { hit in
                            Button {
                                Task { await store.connectToDiscovered(hit) }
                            } label: {
                                Label(hit.serialOrName.isEmpty ? hit.sourceAddress : "\(hit.serialOrName) · \(hit.sourceAddress)",
                                      systemImage: "externaldrive.fill")
                            }
                            .buttonStyle(.plain)
                            .font(.caption.monospaced())
                            .help("UDP 5002 responder \(hit.sourceAddress) (DRINETTM framed: \(hit.isDRINETTMFramed ? "yes" : "no"))")
                        }
                    }
                }

                Section("Demo Mode") {
                    Toggle(isOn: Binding(
                        get: { store.demoModeEnabled },
                        set: { newValue in Task { await store.setDemoMode(newValue) } }
                    )) {
                        Label("Simulated B810i", systemImage: "sparkles.tv")
                    }
                    .help("Opt-in demo: simulated B810i health scenarios. Off by default — the app probes real hardware first and never pre-loads demo data.")
                }
            }
            .navigationSplitViewColumnWidth(min: 210, ideal: 230)
        } detail: {
            Group {
                if let snap = store.snapshot {
                    switch selectedSection ?? .overview {
                    case .overview:
                        OverviewDashboardView(snapshot: snap, store: store)
                    case .volumes:
                        VolumesListView(snapshot: snap, store: store)
                    case .network:
                        NetworkAndSettingsView(snapshot: snap, store: store)
                    case .activity:
                        ActivityLogView(store: store)
                    }
                } else if store.isDiscovering {
                    ContentUnavailableView {
                        Label("Searching for a Drobo B810i", systemImage: "magnifyingglass")
                    } description: {
                        Text("Probing the last connected host, then broadcasting a UDP 5002 discovery probe…")
                    } actions: {
                        Button("Enter Host Manually…") {
                            hostInput = store.savedHostAddress
                            showingConnectSheet = true
                        }
                    }
                } else if let err = store.lastError {
                    ContentUnavailableView {
                        Label("No Drobo B810i Connected", systemImage: "externaldrive.badge.questionmark")
                    } description: {
                        Text(err)
                    } actions: {
                        Button("Retry Discovery") {
                            Task { await store.discoverAndConnect() }
                        }
                        .buttonStyle(.borderedProminent)
                        Button("Connect to B810i…") {
                            hostInput = store.savedHostAddress
                            showingConnectSheet = true
                        }
                        if store.demoModeEnabled {
                            Button("Open Demo (Healthy Scenario)") {
                                Task { await store.switchToSimulation(.healthy) }
                            }
                        } else {
                            Button("Enable Demo Mode…") {
                                Task {
                                    await store.setDemoMode(true)
                                    await store.switchToSimulation(.healthy)
                                }
                            }
                            .help("Opt-in simulator — shows a simulated B810i in a healthy state. Writes stay blocked unless Safe Mode is unlocked.")
                        }
                    }
                } else {
                    ProgressView("Polling Drobo B810i over GORTMGMT…")
                }
            }
            .navigationTitle(store.snapshot?.settings.name ?? "DroboControl")
            .navigationSubtitle(
                store.isSimulated
                    ? "Simulated B810i (Demo Mode)"
                    : (store.isConnected ? "Live TCP 5001 (\(store.savedHostAddress))" : "Real Hardware First · Read-Only")
            )
            .toolbar {
                ToolbarItemGroup(placement: .primaryAction) {
                    if store.isSimulated {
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
                            Label("Scenario: \(store.currentScenario.rawValue)", systemImage: "sparkles.tv")
                        }
                    }

                    Button {
                        Task { await store.setReadOnlySafeMode(!store.isReadOnlyLocked) }
                    } label: {
                        Label(
                            store.isReadOnlyLocked ? "Safe Mode (Read-Only)" : "Writes Unlocked",
                            systemImage: store.isReadOnlyLocked ? "lock.shield.fill" : "lock.open.trianglebadge.exclamationmark.fill"
                        )
                    }
                    .tint(store.isReadOnlyLocked ? .green : .orange)
                    .help("When Safe Mode is locked, all MODE SELECT (0x55) and Data-Out 0xea commands are blocked in software.")

                    Button {
                        Task { await store.refreshNow() }
                    } label: {
                        Label("Refresh", systemImage: "arrow.clockwise")
                    }
                    .disabled(store.isPolling || !store.isConnected)
                }
            }
        }
        .frame(minWidth: 920, minHeight: 620)
        .task {
            if store.mode == .unconnected && store.snapshot == nil {
                await store.discoverAndConnect()
            }
        }
        .sheet(isPresented: $showingConnectSheet) {
            VStack(alignment: .leading, spacing: 16) {
                Text("Connect to Drobo B810i")
                    .font(.headline)
                Text("Connects directly to the B810i management port (TCP 5001, GORTMGMT) with Read-Only Safe Mode enabled — no kexts or root daemon required.")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                TextField("B810i Management IP (e.g. 192.168.10.42)", text: $hostInput)
                    .textFieldStyle(.roundedBorder)

                if !store.discovered.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("UDP 5002 responders (last scan \(store.lastScanAt.map { $0.formatted(date: .omitted, time: .shortened) } ?? "—")):")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        ForEach(store.discovered) { hit in
                            Button {
                                hostInput = hit.sourceAddress
                            } label: {
                                HStack {
                                    Text(hit.sourceAddress)
                                        .font(.body.monospaced())
                                    Spacer()
                                    Text(hit.serialOrName)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }

                HStack {
                    Button(store.isScanning ? "Scanning…" : "Scan Network") {
                        Task { await store.scanNetwork() }
                    }
                    .disabled(store.isScanning)
                    if store.demoModeEnabled {
                        Button("Use Simulator Instead") {
                            showingConnectSheet = false
                            Task { await store.switchToSimulation(.healthy) }
                        }
                    } else {
                        Button("Enable Demo Mode…") {
                            showingConnectSheet = false
                            Task {
                                await store.setDemoMode(true)
                                await store.switchToSimulation(.healthy)
                            }
                        }
                        .help("Opt-in simulator — no real hardware required")
                    }
                    Spacer()
                    Button("Cancel", role: .cancel) {
                        showingConnectSheet = false
                    }
                    Button("Connect (Read-Only)") {
                        showingConnectSheet = false
                        Task { await store.connectToLiveHost(hostInput) }
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
            .padding(22)
            .frame(width: 420)
        }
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
