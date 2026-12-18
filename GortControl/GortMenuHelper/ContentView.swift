//
//  ContentView.swift
//  GortMenuHelper
//

import SwiftUI
import AppKit
import GortKit

struct MenuHelperPopoverView: View {
    @Bindable var store: GortMonitorStore

    private func ledTint(_ state: GortLEDState) -> Color {
        switch state {
        case .green: return Color(red: 0.16, green: 0.86, blue: 0.45)
        case .yellow: return Color(red: 0.98, green: 0.72, blue: 0.14)
        case .yellowGreenFlash: return Color(red: 0.70, green: 0.90, blue: 0.20)
        case .red, .redFlash: return Color(red: 0.98, green: 0.24, blue: 0.26)
        case .empty: return Color.white.opacity(0.12)
        case .gray: return Color.white.opacity(0.28)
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
                             ? "Simulated B810i • \(snap.status.overallLED.rawValue)"
                             : "B810i • \(snap.status.overallLED.rawValue)")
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

                // Authentic 1x8 mini vertical-bay B810i bezel + right-side 10-LED column
                HStack(spacing: 8) {
                    HStack(spacing: 4) {
                        ForEach(snap.bays.sorted(by: { $0.id < $1.id }).prefix(8)) { bay in
                            miniVerticalBay(bay)
                        }
                    }

                    Rectangle()
                        .fill(.white.opacity(0.08))
                        .frame(width: 1)

                    VStack(spacing: 2) {
                        ForEach((0..<10).reversed(), id: \.self) { idx in
                            let isLit = idx < snap.litCapacityLEDCount
                            RoundedRectangle(cornerRadius: 1, style: .continuous)
                                .fill(isLit ? Color(red: 0.12, green: 0.58, blue: 1.0) : Color.white.opacity(0.12))
                                .frame(width: 5, height: 4)
                                .shadow(color: isLit ? Color(red: 0.12, green: 0.58, blue: 1.0).opacity(0.85) : .clear, radius: 2)
                        }
                    }
                }
                .padding(10)
                .frame(height: 82)
                .background(
                    LinearGradient(
                        colors: [Color(red: 0.15, green: 0.16, blue: 0.19), Color(red: 0.08, green: 0.09, blue: 0.11)],
                        startPoint: .top,
                        endPoint: .bottom
                    ),
                    in: RoundedRectangle(cornerRadius: 10, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .strokeBorder(.white.opacity(0.12), lineWidth: 1)
                )

                // Capacity summary
                VStack(alignment: .leading, spacing: 5) {
                    HStack {
                        Text("\(GortFormat.binary(snap.capacity.usedProtected)) used")
                            .font(.caption.weight(.semibold))
                        Spacer()
                        Text("\(GortFormat.binary(snap.capacity.freeProtected)) free")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    GeometryReader { geo in
                        ZStack(alignment: .leading) {
                            Capsule(style: .continuous)
                                .fill(Color.primary.opacity(0.10))
                            Capsule(style: .continuous)
                                .fill(Color(red: 0.12, green: 0.58, blue: 1.0))
                                .frame(width: max(4, geo.size.width * snap.capacity.usedFraction))
                        }
                    }
                    .frame(height: 5)

                    HStack {
                        Text("Updated \(snap.fetchedAt, style: .relative) ago")
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                        Spacer()
                        Text(GortFormat.percentage(snap.capacity.usedFraction))
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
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
                    Label("Open GORT Control", systemImage: "macwindow")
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
        .frame(width: 326)
        .task {
            if store.mode == .unconnected && store.snapshot == nil && !store.isDiscovering {
                await store.discoverAndConnect()
            } else if store.isConnected && store.snapshot == nil {
                store.startAutoPolling(intervalSeconds: 15)
            }
        }
    }

    private func miniVerticalBay(_ bay: ESADriveBay) -> some View {
        let capText: String = {
            guard bay.isPopulated else { return "Empty" }
            let cap = bay.effectiveCapacity
            guard cap > 0 else { return "—" }
            return GortFormat.exactTerabytes(cap)
        }()

        return VStack(spacing: 3) {
            Text("\(bay.id + 1)")
                .font(.system(size: 8, weight: .semibold, design: .monospaced))
                .foregroundStyle(.white.opacity(0.4))

            Spacer(minLength: 0)

            Capsule(style: .continuous)
                .fill(ledTint(bay.led))
                .frame(height: 3.5)
                .shadow(color: bay.led == .empty ? .clear : ledTint(bay.led).opacity(0.9), radius: 3)
        }
        .padding(.horizontal, 3)
        .padding(.vertical, 5)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(
            RoundedRectangle(cornerRadius: 4, style: .continuous)
                .fill(bay.isPopulated ? Color(red: 0.19, green: 0.20, blue: 0.24) : Color(red: 0.06, green: 0.07, blue: 0.09))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 4, style: .continuous)
                .strokeBorder(.white.opacity(bay.isPopulated ? 0.10 : 0.04), lineWidth: 0.75)
        )
        .help("Bay \(bay.id + 1): \(capText) (\(bay.led.rawValue))")
    }

    private func openMainApp() {
        if let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.gortcontrol.GortControl") {
            NSWorkspace.shared.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration())
        }
    }
}

#Preview("Menu Bar Popover") {
    let store = GortMonitorStore(initialMode: .simulated(.driveFailedCritical), preloadedSnapshot: .preview(.driveFailedCritical))
    MenuHelperPopoverView(store: store)
}
