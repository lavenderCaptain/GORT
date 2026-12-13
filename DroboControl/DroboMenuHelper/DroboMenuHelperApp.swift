//
//  DroboMenuHelperApp.swift
//  DroboMenuHelper
//
//  Lightweight macOS menu-bar health monitor (LSUIElement = true) that flags
//  immediately when the Drobo B810i needs attention (drive failure, rebuild,
//  or low protected space).
//

import SwiftUI
import AppKit
import DroboKit

@main
struct DroboMenuHelperApp: App {
    @State private var store = DroboMonitorStore()

    private var statusSymbol: String {
        guard let snap = store.snapshot else { return "externaldrive.badge.questionmark" }
        switch snap.status.severity {
        case .healthy: return "externaldrive.fill.badge.checkmark"
        case .rebuilding: return "externaldrive.fill.badge.timemachine"
        case .warning: return "externaldrive.trianglebadge.exclamationmark"
        case .critical: return "externaldrive.fill.badge.xmark"
        // `DroboHealthSeverity` is a DroboKit type; keep the menu bar icon working if a
        // future severity is added rather than failing to compile in Swift 6 mode.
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
