//
//  DroboThemeAndChassisView.swift
//  DroboControl
//
//  Visual design system, anodized-aluminum B810i 8-bay hardware bezel,
//  drive sled buttons, and glowing LED indicators used across DroboControl.
//
//  Design notes:
//  - Uses restrained native macOS material surfaces with 1px hairline borders
//    (`droboCard()`) for content panels, reserving high-contrast dark anodized
//    metal exclusively for the physical B810i front bezel.
//  - LED colors follow DroboDevice::SetStatusColor (@ 0x100280ca8) semantics.
//

import SwiftUI
import DroboKit

// MARK: - Color & Surface Palette

enum DroboPalette {
    /// Maps a decoded `DroboLEDState` to its physical front-panel LED color.
    static func ledColor(_ state: DroboLEDState) -> Color {
        switch state {
        case .green: return Color(red: 0.16, green: 0.84, blue: 0.44)
        case .yellow: return Color(red: 0.96, green: 0.72, blue: 0.12)
        case .yellowGreenFlash: return Color(red: 0.68, green: 0.88, blue: 0.18)
        case .red, .redFlash: return Color(red: 0.96, green: 0.25, blue: 0.26)
        case .empty: return Color.white.opacity(0.12)
        case .gray: return Color.white.opacity(0.26)
        @unknown default: return Color.white.opacity(0.20)
        }
    }

    /// Signature Drobo blue used for the 10-segment capacity LED bar and gauges.
    static let capacityBlue = Color(red: 0.10, green: 0.56, blue: 0.98)
    static let chassisTop = Color(red: 0.15, green: 0.16, blue: 0.19)
    static let chassisBottom = Color(red: 0.09, green: 0.10, blue: 0.12)
    static let sledFace = Color(red: 0.18, green: 0.19, blue: 0.23)
    static let sledEmpty = Color(red: 0.08, green: 0.09, blue: 0.11)
}

// MARK: - Unified Card Surface Modifier

struct DroboCardModifier: ViewModifier {
    var padding: CGFloat = 18
    var cornerRadius: CGFloat = 12

    func body(content: Content) -> some View {
        content
            .padding(padding)
            .background(
                Color(nsColor: .controlBackgroundColor),
                in: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
            )
    }
}

extension View {
    /// Applies the standard macOS inspector card surface with consistent padding and a 1px hairline border.
    func droboCard(padding: CGFloat = 18, cornerRadius: CGFloat = 12) -> some View {
        modifier(DroboCardModifier(padding: padding, cornerRadius: cornerRadius))
    }
}

// MARK: - Physical B810i 8-Bay Chassis Bezel

/// Interactive 8-bay front-bezel visualization matching the physical Drobo B810i
/// hardware layout (2 columns x 4 horizontal sleds) and 10-LED capacity bar.
struct B810iChassisCard: View {
    let snapshot: DroboSnapshot
    @Binding var selectedBayID: Int?
    @State private var pulse = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            // Compact bezel header with live status orb, device title, and hardware metadata
            HStack(alignment: .center, spacing: 10) {
                LEDOrb(state: snapshot.status.overallLED, pulse: pulse, size: 10)
                Text(snapshot.settings.name)
                    .font(.system(.headline, design: .default, weight: .semibold))
                Text("Drobo B810i")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                if DroboDiscovery.isSimulatorSerial(snapshot.serialNumber) {
                    Text("SIM")
                        .font(.system(size: 9, weight: .bold))
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1.5)
                        .background(Color.blue.opacity(0.16), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                        .foregroundStyle(.blue)
                } else if snapshot.host.contains("Simulated") {
                    Text("MOCK")
                        .font(.system(size: 9, weight: .bold))
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1.5)
                        .background(Color.purple.opacity(0.16), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                        .foregroundStyle(.purple)
                }
                Spacer()
                Text("SN \(snapshot.serialNumber)  ·  FW \(snapshot.firmware.displayVersion)")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }

            // Dark anodized-aluminum bay enclosure
            VStack(spacing: 14) {
                let leftColumn = snapshot.bays.filter { $0.id < 4 }
                let rightColumn = snapshot.bays.filter { $0.id >= 4 && $0.id < 8 }

                HStack(spacing: 12) {
                    VStack(spacing: 8) {
                        ForEach(leftColumn) { bay in
                            DriveSledButton(
                                bay: bay,
                                isSelected: selectedBayID == bay.id,
                                pulse: pulse
                            ) {
                                withAnimation(.snappy(duration: 0.18)) {
                                    selectedBayID = bay.id
                                }
                            }
                        }
                    }
                    VStack(spacing: 8) {
                        ForEach(rightColumn) { bay in
                            DriveSledButton(
                                bay: bay,
                                isSelected: selectedBayID == bay.id,
                                pulse: pulse
                            ) {
                                withAnimation(.snappy(duration: 0.18)) {
                                    selectedBayID = bay.id
                                }
                            }
                        }
                    }
                }

                // Bottom bezel strip: Power LED + 10-segment Drobo blue capacity bar + percentage
                HStack(spacing: 14) {
                    HStack(spacing: 6) {
                        Circle()
                            .fill(Color(red: 0.16, green: 0.84, blue: 0.44))
                            .frame(width: 6, height: 6)
                            .shadow(color: .green.opacity(0.65), radius: 3)
                        Text("PWR")
                            .font(.system(size: 10, weight: .semibold, design: .monospaced))
                            .foregroundStyle(.white.opacity(0.55))
                    }

                    Spacer()

                    HStack(spacing: 5) {
                        ForEach(0..<10, id: \.self) { idx in
                            let isLit = idx < snapshot.litCapacityLEDCount
                            RoundedRectangle(cornerRadius: 2, style: .continuous)
                                .fill(isLit ? DroboPalette.capacityBlue : Color.white.opacity(0.11))
                                .frame(width: 20, height: 5)
                                .shadow(
                                    color: isLit ? DroboPalette.capacityBlue.opacity(0.85) : .clear,
                                    radius: 4
                                )
                        }
                    }

                    Spacer()

                    Text("\(Int((snapshot.capacity.usedFraction * 100).rounded()))% USED")
                        .font(.system(size: 10, weight: .medium, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.55))
                }
                .padding(.horizontal, 6)
                .padding(.top, 2)
            }
            .padding(16)
            .background(
                LinearGradient(
                    colors: [DroboPalette.chassisTop, DroboPalette.chassisBottom],
                    startPoint: .top,
                    endPoint: .bottom
                ),
                in: RoundedRectangle(cornerRadius: 14, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .strokeBorder(.white.opacity(0.12), lineWidth: 1)
            )
            .shadow(color: .black.opacity(0.22), radius: 10, y: 4)
        }
        .onAppear {
            withAnimation(.easeInOut(duration: 0.85).repeatForever(autoreverses: true)) {
                pulse = true
            }
        }
    }
}

// MARK: - Individual Drive Bay Sled

/// Selectable sled button representing one physical bay (`1...8`) inside the B810i bezel.
struct DriveSledButton: View {
    let bay: ESADriveBay
    let isSelected: Bool
    let pulse: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 11) {
                Text("\(bay.id + 1)")
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .foregroundStyle(.white.opacity(0.45))
                    .frame(width: 12, alignment: .trailing)

                LEDOrb(state: bay.led, pulse: pulse, size: 8)

                if bay.isPopulated {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(bay.manufacturer.isEmpty ? "SATA Drive" : bay.manufacturer)
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(.white.opacity(0.92))
                                .lineLimit(1)
                            if bay.diskKind == .ssd {
                                Text("SSD")
                                    .font(.system(size: 9, weight: .bold))
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 1)
                                    .background(Color.cyan.opacity(0.20), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                                    .foregroundStyle(.cyan)
                            }
                        }
                        HStack(spacing: 8) {
                            Text(DroboFormat.exactTerabytes(bay.physicalCapacity))
                                .font(.system(size: 11, weight: .medium, design: .monospaced))
                                .foregroundStyle(.white.opacity(0.68))
                            if bay.temperatureCelsius > 0 {
                                Text("\(bay.temperatureCelsius)°C")
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundStyle(bay.temperatureCelsius >= 45 ? .orange : .white.opacity(0.45))
                            }
                            if bay.led != .green {
                                Text(bay.led.rawValue.uppercased())
                                    .font(.system(size: 9, weight: .bold))
                                    .foregroundStyle(DroboPalette.ledColor(bay.led))
                            }
                        }
                    }
                } else {
                    Text("Empty Bay")
                        .font(.system(size: 12, weight: .regular))
                        .foregroundStyle(.white.opacity(0.30))
                }

                Spacer(minLength: 4)

                // Subtle sled latch indicator on the right edge
                RoundedRectangle(cornerRadius: 2, style: .continuous)
                    .fill(.white.opacity(bay.isPopulated ? 0.14 : 0.04))
                    .frame(width: 4, height: 24)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .background(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill(bay.isPopulated ? DroboPalette.sledFace : DroboPalette.sledEmpty)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .strokeBorder(
                        isSelected ? Color.accentColor : .white.opacity(bay.isPopulated ? 0.10 : 0.05),
                        lineWidth: isSelected ? 1.75 : 1
                    )
            )
        }
        .buttonStyle(.plain)
    }
}

// MARK: - Glowing Front-Panel LED Indicator

/// Renders a solid or pulsing status LED matching the Drobo B810i's bezel optics.
struct LEDOrb: View {
    let state: DroboLEDState
    let pulse: Bool
    var size: CGFloat = 10

    private var activeColor: Color {
        if state == .yellowGreenFlash && pulse {
            return DroboPalette.ledColor(.green)
        }
        return DroboPalette.ledColor(state)
    }

    var body: some View {
        Circle()
            .fill(activeColor)
            .frame(width: size, height: size)
            .opacity((state == .redFlash || state == .yellowGreenFlash) && pulse ? 0.35 : 1.0)
            .shadow(
                color: state == .empty ? .clear : activeColor.opacity(0.85),
                radius: (state == .redFlash || state == .yellowGreenFlash) ? 5 : 3
            )
    }
}
