//
//  GortMenuHelperApp.swift
//  GortMenuHelper
//
//  Lightweight macOS menu-bar health monitor (LSUIElement = true) that flags
//  immediately when the B810i needs attention (drive failure, rebuild,
//  or low protected space).
//

import SwiftUI
import AppKit
import GortKit

@main
struct GortMenuHelperApp: App {
    @State private var store: GortMonitorStore

    init() {
        let monitorStore = GortMonitorStore()
        _store = State(initialValue: monitorStore)
        // Start discovery & background polling immediately at launch so the menu-bar
        // icon reflects live array health before the popover is ever opened.
        Task { @MainActor in
            await monitorStore.discoverAndConnect()
        }
    }

    private var statusSymbol: String {
        guard let snap = store.snapshot else { return "externaldrive.badge.questionmark" }
        switch snap.status.severity {
        case .healthy: return "externaldrive.fill.badge.checkmark"
        case .rebuilding: return "externaldrive.fill.badge.timemachine"
        case .warning: return "externaldrive.trianglebadge.exclamationmark"
        case .critical: return "externaldrive.fill.badge.xmark"
        @unknown default: return "externaldrive.badge.questionmark"
        }
    }

    var body: some Scene {
        MenuBarExtra {
            MenuHelperPopoverView(store: store)
        } label: {
            HStack(spacing: 4) {
                Image(systemName: statusSymbol)
                if let snap = store.snapshot, snap.status.severity >= .warning {
                    Text("!")
                        .font(.caption.weight(.heavy))
                }
            }
        }
        .menuBarExtraStyle(.window)
    }
}
