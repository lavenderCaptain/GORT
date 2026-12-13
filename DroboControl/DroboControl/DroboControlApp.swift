//
//  DroboControlApp.swift
//  DroboControl
//

import SwiftUI
import AppKit
import DroboKit

@main
struct DroboControlApp: App {
    @State private var store = DroboMonitorStore()

    private enum PreviewView: String, CaseIterable {
        case dashboard, chassis, overview, volumes, network, activity
    }

    init() {
        let args = CommandLine.arguments
        // Single-image headless renderer (sandbox-safe: PNG bytes go to stdout):
        //   DroboControl --png <view> <width> <height> [scenarioRawValue]
        // <view> ∈ dashboard|chassis|overview|volumes|network|activity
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
            let store = DroboMonitorStore(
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

    var body: some Scene {
        WindowGroup {
            ContentView(store: store)
        }
        .windowToolbarStyle(.unified(showsTitle: true))
    }

    // MARK: - Off-Screen UI Fidelity Rendering (AppKit-hosted, stdout PNG)
    //
    // List / ScrollView / NavigationSplitView are AppKit-backed and do NOT render
    // under SwiftUI's ImageRenderer (they emit a system placeholder). We therefore
    // host the view in a real NSWindow and capture it with cacheDisplay, which
    // gives AppKit-backed views a proper backing context.

    @MainActor
    private static func renderView(
        _ view: PreviewView,
        store: DroboMonitorStore,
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
            content = AnyView(ContentView(store: store))
        case .chassis:
            content = AnyView(B810iChassisCard(snapshot: snap, selectedBayID: .constant(nil)))
        case .overview:
            content = AnyView(OverviewDashboardView(snapshot: snap, store: store))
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
