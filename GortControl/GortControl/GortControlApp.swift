//
//  GortControlApp.swift
//  GortControl
//

import SwiftUI
import AppKit
import GortKit

@main
struct GortControlApp: App {
    @State private var store = GortMonitorStore()
    @State private var selectedSection: SidebarSection? = .overview
    @AppStorage("gort.showMenuBarExtra") private var showMenuBarExtra: Bool = true

    private enum PreviewView: String, CaseIterable {
        case dashboard, chassis, overview, capacity, volumes, network, activity
    }

    init() {
        let args = CommandLine.arguments
        // Single-image headless renderer (sandbox-safe: PNG bytes go to stdout):
        //   GortControl --png <view> <width> <height> [scenarioRawValue]
        // <view> ∈ dashboard|chassis|overview|capacity|volumes|network|activity
        // The shell redirects stdout to a file. No screen-recording permission needed.
        if let i = args.firstIndex(of: "--png"),
           i + 3 < args.count {
            let name = args[i + 1]
            let width = CGFloat(Double(args[i + 2]) ?? 800)
            let height = CGFloat(Double(args[i + 3]) ?? 600)
            let scenario = (i + 4 < args.count)
                ? (SimulatedB810iTransport.Scenario(rawValue: args[i + 4]) ?? .healthy)
                : .healthy
            let view: PreviewView? = PreviewView(rawValue: name)
            guard let view else {
                FileHandle.standardError.write(Data("error: unknown view '\(name)' (options: \(PreviewView.allCases.map(\.rawValue).joined(separator: ",")))\n".utf8))
                exit(2)
            }
            let store = GortMonitorStore(
                initialMode: .simulated(scenario),
                preloadedSnapshot: .preview(scenario)
            )
            Task { @MainActor in
                let png = await Self.renderView(view, store: store, width: width, height: height)
                guard let png else {
                    FileHandle.standardError.write(Data("error: render failed for \(view.rawValue)\n".utf8))
                    exit(1)
                }
                FileHandle.standardOutput.write(png)
                exit(0)
            }
        }
    }

    private var menuBarInsertedBinding: Binding<Bool> {
        Binding(
            get: { showMenuBarExtra },
            set: { newValue in
                guard newValue != showMenuBarExtra else { return }
                showMenuBarExtra = newValue
            }
        )
    }

    var body: some Scene {
        WindowGroup {
            ContentView(store: store, selectedSection: $selectedSection)
        }
        .windowToolbarStyle(.unified(showsTitle: true))
        .commands {
            CommandGroup(after: .toolbar) {
                Button("Refresh Array Status") {
                    Task { await store.refreshNow() }
                }
                .keyboardShortcut("r", modifiers: .command)
                .disabled(store.isPolling || !store.isConnected)

                Button(store.isReadOnlyLocked ? "Unlock Management Writes" : "Engage Read-Only Safe Mode") {
                    Task { await store.setReadOnlySafeMode(!store.isReadOnlyLocked) }
                }
                .keyboardShortcut("l", modifiers: [.command, .shift])

                Divider()

                Button("Status") { selectedSection = .overview }
                    .keyboardShortcut("1", modifiers: .command)
                Button("Capacity") { selectedSection = .capacity }
                    .keyboardShortcut("2", modifiers: .command)
                Button("Volumes") { selectedSection = .volumes }
                    .keyboardShortcut("3", modifiers: .command)
                Button("Events") { selectedSection = .activity }
                    .keyboardShortcut("4", modifiers: .command)
                Button("Settings & Tools") { selectedSection = .network }
                    .keyboardShortcut("5", modifiers: .command)
            }
        }

        MenuBarExtra(isInserted: menuBarInsertedBinding) {
            MenuBarStatusPopoverView(store: store, selectedSection: $selectedSection)
        } label: {
            MenuBarStatusIcon(store: store)
        }
        .menuBarExtraStyle(.window)
    }

    // MARK: - Off-Screen UI Fidelity Rendering (AppKit-hosted, stdout PNG)
    //
    // List / ScrollView / NavigationSplitView / Table are AppKit-backed and do NOT render
    // under SwiftUI's ImageRenderer (they emit a system placeholder). We therefore
    // host the view in a real NSWindow and capture it with cacheDisplay, which
    // gives AppKit-backed views a proper backing context.

    @MainActor
    private static func renderView(
        _ view: PreviewView,
        store: GortMonitorStore,
        width: CGFloat,
        height: CGFloat
    ) async -> Data? {
        guard var snap = store.snapshot else { return nil }

        // Populate the activity log and device event log (0xea 0x22) the same way the live
        // app does, so the Overview and Event Log previews are representative rather than empty.
        await store.refreshNow()
        await store.refreshUserEventLog()
        snap = store.snapshot ?? snap

        let content: AnyView
        switch view {
        case .dashboard:
            content = AnyView(ContentView(store: store, selectedSection: .constant(.overview)))
        case .chassis:
            content = AnyView(B810iChassisCard(snapshot: snap, selectedBayID: .constant(0)))
        case .overview:
            content = AnyView(OverviewDashboardView(snapshot: snap, store: store))
        case .capacity:
            content = AnyView(CapacityDashboardView(snapshot: snap, store: store))
        case .volumes:
            content = AnyView(VolumesListView(snapshot: snap, store: store))
        case .network:
            content = AnyView(NetworkAndSettingsView(snapshot: snap, store: store))
        case .activity:
            content = AnyView(EventLogSectionView(store: store))
        }

        let scale: CGFloat = 2.0
        let pxW = Int(width * scale)
        let pxH = Int(height * scale)
        guard let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: pxW,
            pixelsHigh: pxH,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        ) else { return nil }
        rep.size = NSSize(width: width, height: height)

        let hosting = NSHostingView(
            rootView: content
                .frame(width: width, height: height)
                .background(Color(nsColor: .windowBackgroundColor))
        )
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: width, height: height),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        window.contentView = hosting
        window.backgroundColor = .windowBackgroundColor
        window.orderFront(nil)
        hosting.layoutSubtreeIfNeeded()
        window.display()

        hosting.cacheDisplay(in: hosting.bounds, to: rep)
        window.orderOut(nil)

        return rep.representation(using: .png, properties: [:])
    }
}

private struct MenuBarStatusIcon: View {
    let store: GortMonitorStore

    private var symbolName: String {
        guard let snap = store.snapshot else {
            return store.isDiscovering ? "externaldrive.badge.timemachine" : "externaldrive.badge.questionmark"
        }
        switch snap.status.severity {
        case .healthy: return "externaldrive.fill.badge.checkmark"
        case .rebuilding: return "externaldrive.fill.badge.timemachine"
        case .warning: return "externaldrive.trianglebadge.exclamationmark"
        case .critical: return "externaldrive.fill.badge.xmark"
        @unknown default: return "externaldrive.badge.questionmark"
        }
    }

    var body: some View {
        Label {
            if let snap = store.snapshot, snap.status.severity >= .warning {
                Text("!")
            } else {
                Text("GORT Control")
            }
        } icon: {
            Image(systemName: symbolName)
        }
    }
}

private struct MenuBarStatusPopoverView: View {
    @Bindable var store: GortMonitorStore
    @Binding var selectedSection: SidebarSection?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let snap = store.snapshot {
                HStack(spacing: 8) {
                    LEDOrb(state: snap.status.overallLED, pulse: false, size: 9)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(snap.settings.name)
                            .font(.headline)
                        let hostText = store.activeHostAddress.isEmpty ? "Connected" : store.activeHostAddress
                        Text("\(hostText) · \(snap.status.overallLED.rawValue)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }

                if snap.status.severity > .healthy {
                    Text(snap.status.summaryMessage)
                        .font(.caption.weight(.medium))
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(
                            (snap.status.severity == .critical ? Color.red : Color.orange).opacity(0.14),
                            in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                        )
                }

                MiniChassisPreview(snapshot: snap)

                HStack {
                    Text("\(GortFormat.binary(snap.capacity.usedProtected)) used")
                        .font(.caption.monospacedDigit().weight(.medium))
                    Spacer()
                    Text("\(GortFormat.binary(snap.capacity.freeProtected)) free")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            } else if store.isDiscovering {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Scanning network for array…")
                        .font(.subheadline)
                }
                .padding(.vertical, 8)
            } else {
                HStack {
                    Text("No array connected")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Scan") {
                        Task { await store.scanNetwork() }
                    }
                    .controlSize(.small)
                }
                .padding(.vertical, 6)
            }

            Divider()

            HStack {
                Button("Show Main Window") {
                    NSApp.activate(ignoringOtherApps: true)
                    for window in NSApp.windows where window.canBecomeMain {
                        window.makeKeyAndOrderFront(nil)
                    }
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)

                Spacer()

                Button {
                    Task { await store.refreshNow() }
                } label: {
                    if store.isPolling {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: "arrow.clockwise")
                    }
                }
                .buttonStyle(.borderless)
                .disabled(store.isPolling || !store.isConnected)
                .help("Refresh Now")
            }
        }
        .padding(14)
        .frame(width: 300)
    }
}
