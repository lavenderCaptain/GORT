//
//  ContentView.swift
//  DroboMenuHelper
//

import SwiftUI
import AppKit
import DroboKit

struct MenuHelperPopoverView: View {
    @Bindable var store: DroboMonitorStore

    private func ledTint(_ state: DroboLEDState) -> Color {
        switch state {
        case .green: return Color(red: 0.16, green: 0.88, blue: 0.44)
        case .yellow: return Color(red: 1.00, green: 0.76, blue: 0.14)
        case .yellowGreenFlash: return Color(red: 0.72, green: 0.92, blue: 0.20)
        case .red, .redFlash: return Color(red: 1.00, green: 0.24, blue: 0.26)
        case .empty: return Color.white.opacity(0.14)
        case .gray: return Color.gray
        // `DroboLEDState` lives in DroboKit, so future cases must degrade gracefully
        // instead of becoming a compile error under the Swift 6 language mode.
        @unknown default: return Color.white.opacity(0.20)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let snap = store.snapshot {
                // Header
                HStack {
                    Circle()
                        .fill(ledTint(snap.status.overallLED))
                        .frame(width: 10, height: 10)
                        .shadow(color: ledTint(snap.status.overallLED).opacity(0.8), radius: 4)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(snap.settings.name)
                            .font(.headline)
                        Text(store.isSimulated
                             ? "Simulated B810i (Demo)  •  \(snap.status.overallLED.rawValue)"
                             : "Drobo B810i  •  \(snap.status.overallLED.rawValue)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if store.isSimulated {
                        Menu {
                            ForEach(SimulatedB810iTransport.Scenario.allCases, id: \.self) { sc in
                                Button(sc.rawValue) {
                                    Task { await store.switchToSimulation(sc) }
                                }
                            }
                        } label: {
                            Image(systemName: "sparkles.tv")
                                .help("Switch Simulator Scenario")
                        }
                        .menuStyle(.borderlessButton)
                        .fixedSize()
                    }
                }

                // Alert callout if non-healthy
                if snap.status.severity > .healthy {
                    HStack(spacing: 8) {
                        Image(systemName: snap.status.severity == .critical ? "exclamationmark.octagon.fill" : "exclamationmark.triangle.fill")
                            .foregroundStyle(snap.status.severity == .critical ? .red : .orange)
                        Text(snap.status.summaryMessage)
                            .font(.caption.weight(.medium))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background((snap.status.severity == .critical ? Color.red : Color.orange).opacity(0.14),
                                in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                }

                // Mini 8-bay chassis LED grid (2 columns x 4 rows)
                VStack(spacing: 6) {
                    ForEach(0..<4, id: \.self) { row in
                        HStack(spacing: 8) {
                            miniBayPill(snap.bays[row])
                            miniBayPill(snap.bays[row + 4])
                        }
                    }
                }
                .padding(10)
                .background(Color.black.opacity(0.24), in: RoundedRectangle(cornerRadius: 12, style: .continuous))

                // Capacity summary + 10-LED bar
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("\(DroboFormat.bytes(snap.capacity.usedProtected)) used")
                            .font(.caption.weight(.semibold))
                        Spacer()
                        Text("\(DroboFormat.bytes(snap.capacity.freeProtected)) free")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    HStack(spacing: 4) {
                        ForEach(0..<10, id: \.self) { idx in
                            RoundedRectangle(cornerRadius: 2)
                                .fill(idx < snap.litCapacityLEDCount ? Color(red: 0.14, green: 0.62, blue: 1.0) : Color.primary.opacity(0.12))
                                .frame(height: 5)
                        }
                    }
                }
            } else if store.isDiscovering {
                HStack {
                    ProgressView().controlSize(.small)
                    Text("Searching for a B810i…")
                        .font(.subheadline)
                }
                .padding(.vertical, 12)
            } else {
                HStack {
                    Image(systemName: "externaldrive.badge.questionmark")
                        .foregroundStyle(.secondary)
                    Text("No B810i connected")
                        .font(.subheadline)
                    Spacer()
                    Button("Retry") {
                        Task { await store.discoverAndConnect() }
                    }
                    .buttonStyle(.borderless)
                    .font(.caption)
                }
                .padding(.vertical, 12)
            }

            Divider()

            HStack {
                Button {
                    openMainApp()
                } label: {
                    Label("Open DroboControl", systemImage: "macwindow")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)

                Spacer()

                Button {
                    Task { await store.refreshNow() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.borderless)
                .help("Poll Now")

                Button("Quit") {
                    NSApplication.shared.terminate(nil)
                }
                .buttonStyle(.borderless)
                .font(.caption)
                .foregroundStyle(.secondary)
            }
        }
        .padding(16)
        .frame(width: 310)
        .task {
            if store.mode == .unconnected && store.snapshot == nil {
                await store.discoverAndConnect()
            } else if store.snapshot == nil {
                store.startAutoPolling(intervalSeconds: 15)
            }
        }
    }

    private func miniBayPill(_ bay: ESADriveBay) -> some View {
        HStack(spacing: 6) {
            Circle()
                .fill(ledTint(bay.led))
                .frame(width: 7, height: 7)
            Text("Bay \(bay.id + 1)")
                .font(.system(size: 10, weight: .semibold, design: .monospaced))
            Spacer()
            Text(bay.isPopulated ? DroboFormat.exactTerabytes(bay.physicalCapacity) : "Empty")
                .font(.system(size: 10, design: .monospaced))
                .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
        .background(.regularMaterial.opacity(0.6), in: RoundedRectangle(cornerRadius: 7, style: .continuous))
    }

    private func openMainApp() {
        if let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.droboctl.DroboControl") {
            NSWorkspace.shared.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration())
        }
    }
}

#Preview("Menu Bar Popover") {
    let store = DroboMonitorStore(initialMode: .simulated(.driveFailedCritical), preloadedSnapshot: .preview(.driveFailedCritical))
    MenuHelperPopoverView(store: store)
}
