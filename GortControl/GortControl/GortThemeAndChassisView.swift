//
//  GortThemeAndChassisView.swift
//  GortControl
//
//  Visual design system, authentic B810i 8-bay vertical hardware bezel,
//  miniature sidebar chassis preview, drive sled buttons, and LED indicators.
//

import SwiftUI
import GortKit

// MARK: - Color & Surface Palette

enum GortPalette {
    /// Maps a decoded `GortLEDState` to its physical front-panel LED color.
    static func ledColor(_ state: GortLEDState) -> Color {
        switch state {
        case .green: return Color(red: 0.16, green: 0.86, blue: 0.45)
        case .yellow: return Color(red: 0.98, green: 0.72, blue: 0.14)
        case .yellowGreenFlash: return Color(red: 0.70, green: 0.90, blue: 0.20)
        case .red, .redFlash: return Color(red: 0.98, green: 0.24, blue: 0.26)
        case .empty: return Color.white.opacity(0.10)
        case .gray: return Color.white.opacity(0.28)
        @unknown default: return Color.white.opacity(0.20)
        }
    }

    /// Signature capacity blue used for the 10-segment capacity LED bar and gauges.
    static let capacityBlue = Color(red: 0.12, green: 0.58, blue: 1.00)
    static let beyondRaidAmber = Color(red: 0.92, green: 0.58, blue: 0.12)
    static let chassisTop = Color(red: 0.15, green: 0.16, blue: 0.19)
    static let chassisBottom = Color(red: 0.08, green: 0.09, blue: 0.11)
    static let sledFace = Color(red: 0.17, green: 0.18, blue: 0.22)
    static let sledEmpty = Color(red: 0.07, green: 0.08, blue: 0.10)
}

// MARK: - Unified Card Surface Modifier

struct GortCardModifier: ViewModifier {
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
                    .strokeBorder(Color(nsColor: .separatorColor).opacity(0.55), lineWidth: 1)
            )
    }
}

extension View {
    /// Applies the standard macOS inspector card surface with consistent padding and hairline border.
    func gortCard(padding: CGFloat = 18, cornerRadius: CGFloat = 12) -> some View {
        modifier(GortCardModifier(padding: padding, cornerRadius: cornerRadius))
    }
}

// MARK: - Physical B810i 8-Bay Chassis Bezel (1x8 Vertical Bays + Right 10-LED Column)

/// Interactive 8-bay front-bezel visualization matching the physical B810i
/// hardware layout: 8 vertical drive slots side-by-side with bottom LED slits,
/// plus the vertical 10-LED blue capacity column and power indicator on the right.
struct B810iChassisCard: View {
    let snapshot: GortSnapshot
    @Binding var selectedBayID: Int?
    @State private var pulse = false

    private var hasFlashingLED: Bool {
        let overallFlashing = snapshot.status.overallLED == .redFlash || snapshot.status.overallLED == .yellowGreenFlash
        let anyBayFlashing = snapshot.bays.contains { $0.led == .redFlash || $0.led == .yellowGreenFlash }
        return overallFlashing || anyBayFlashing
    }

    private var sortedBays: [ESADriveBay] {
        snapshot.bays.sorted { $0.id < $1.id }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            // Compact bezel header with live status orb, unit name, and hardware metadata
            HStack(alignment: .center, spacing: 8) {
                LEDOrb(state: snapshot.status.overallLED, pulse: pulse, size: 10)
                Text(snapshot.settings.name)
                    .font(.system(.headline, design: .default, weight: .semibold))
                    .lineLimit(1)
                Text("B810i")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
                    .fixedSize()

                if GortDiscovery.isSimulatorSerial(snapshot.serialNumber) {
                    Text("SIM")
                        .font(.system(size: 9, weight: .bold))
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1.5)
                        .background(Color.blue.opacity(0.16), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                        .foregroundStyle(.blue)
                        .fixedSize()
                } else if snapshot.host.contains("Simulated") {
                    Text("MOCK")
                        .font(.system(size: 9, weight: .bold))
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1.5)
                        .background(Color.purple.opacity(0.16), in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                        .foregroundStyle(.purple)
                        .fixedSize()
                }

                Spacer(minLength: 8)

                Text("SN \(snapshot.serialNumber) · FW \(snapshot.firmware.displayVersion)")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.82)
                    .textSelection(.enabled)
            }

            // Dark anodized-aluminum B810i front bezel
            HStack(alignment: .center, spacing: 12) {
                // 8 vertical drive slots side-by-side (left to right: Bay 1...8)
                HStack(spacing: 6) {
                    ForEach(sortedBays.prefix(8)) { bay in
                        VerticalDriveBayButton(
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

                // Thin machined separator between bays and right LED column
                Rectangle()
                    .fill(.white.opacity(0.08))
                    .frame(width: 1)
                    .padding(.vertical, 4)

                // Right-side vertical 10-LED blue capacity column + Power/Status LEDs
                VStack(spacing: 8) {
                    VStack(spacing: 5) {
                        ForEach((0..<10).reversed(), id: \.self) { idx in
                            let isLit = idx < snapshot.litCapacityLEDCount
                            RoundedRectangle(cornerRadius: 2.5, style: .continuous)
                                .fill(isLit ? GortPalette.capacityBlue : Color.white.opacity(0.11))
                                .frame(width: 7, height: 11)
                                .shadow(
                                    color: isLit ? GortPalette.capacityBlue.opacity(0.9) : .clear,
                                    radius: 4
                                )
                        }
                    }
                    .padding(.top, 4)
                    .help("Pool capacity: \(Int((snapshot.capacity.usedFraction * 100).rounded()))% used (\(snapshot.litCapacityLEDCount)/10 LEDs)")

                    Spacer(minLength: 4)

                    VStack(spacing: 5) {
                        LEDOrb(state: snapshot.status.overallLED, pulse: pulse, size: 6)
                        Circle()
                            .fill(Color(red: 0.16, green: 0.86, blue: 0.45))
                            .frame(width: 6, height: 6)
                            .shadow(color: .green.opacity(0.65), radius: 3)
                        Text("PWR")
                            .font(.system(size: 8, weight: .semibold, design: .monospaced))
                            .foregroundStyle(.white.opacity(0.5))
                    }
                }
                .frame(width: 24)
            }
            .padding(14)
            .frame(height: 224)
            .background(
                LinearGradient(
                    colors: [GortPalette.chassisTop, GortPalette.chassisBottom],
                    startPoint: .top,
                    endPoint: .bottom
                ),
                in: RoundedRectangle(cornerRadius: 14, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .strokeBorder(.white.opacity(0.12), lineWidth: 1)
            )
            .shadow(color: .black.opacity(0.18), radius: 8, y: 3)
        }
        .onAppear { updatePulseAnimation() }
        .onChange(of: hasFlashingLED) { _, _ in updatePulseAnimation() }
    }

    private func updatePulseAnimation() {
        if hasFlashingLED {
            withAnimation(.easeInOut(duration: 0.75).repeatForever(autoreverses: true)) {
                pulse = true
            }
        } else {
            withAnimation(.easeOut(duration: 0.2)) {
                pulse = false
            }
        }
    }
}

// MARK: - Vertical Drive Bay Sled (1x8 B810i Front-Bezel Bay)

/// Selectable vertical bay representing one physical slot (`1...8`) inside the B810i bezel.
struct VerticalDriveBayButton: View {
    let bay: ESADriveBay
    let isSelected: Bool
    let pulse: Bool
    let action: () -> Void

    @State private var isHovered = false

    private var ledColor: Color {
        GortPalette.ledColor(bay.led)
    }

    private var bayAmbientTint: Color {
        guard bay.isPopulated else { return .clear }
        switch bay.led {
        case .green: return ledColor.opacity(isHovered || isSelected ? 0.22 : 0.14)
        case .yellow, .yellowGreenFlash: return ledColor.opacity(0.24)
        case .red, .redFlash: return ledColor.opacity(0.28)
        default: return .white.opacity(0.05)
        }
    }

    private var capacityLabel: String {
        guard bay.isPopulated else { return "Empty" }
        let cap = bay.effectiveCapacity
        guard cap > 0 else { return "Drive" }
        let tb = Double(cap) / 1_000_000_000_000.0
        if tb >= 1.0 {
            return tb.truncatingRemainder(dividingBy: 1) == 0
                ? String(format: "%.0f TB", tb)
                : String(format: "%.1f TB", tb)
        }
        let gb = Double(cap) / 1_000_000_000.0
        return String(format: "%.0f GB", gb)
    }

    var body: some View {
        Button(action: action) {
            VStack(spacing: 6) {
                // Top recessed bay index
                Text("\(bay.id + 1)")
                    .font(.system(size: 10, weight: .semibold, design: .monospaced))
                    .foregroundStyle(.white.opacity(isSelected ? 0.90 : 0.42))
                    .padding(.top, 7)

                Spacer(minLength: 2)

                // Vertical capacity readout (rotated -90° like the physical bezel)
                if bay.isPopulated {
                    VStack(spacing: 4) {
                        Text(capacityLabel)
                            .font(.system(size: 12, weight: .bold, design: .rounded))
                            .foregroundStyle(.white.opacity(0.92))
                            .fixedSize()
                            .rotationEffect(.degrees(90))
                            .frame(width: 20, height: 64)

                        if bay.diskKind == .ssd {
                            Text("SSD")
                                .font(.system(size: 8, weight: .heavy))
                                .padding(.horizontal, 4)
                                .padding(.vertical, 1)
                                .background(Color.cyan.opacity(0.24), in: RoundedRectangle(cornerRadius: 3, style: .continuous))
                                .foregroundStyle(.cyan)
                        } else if bay.temperatureCelsius >= 45 {
                            Text("\(bay.temperatureCelsius)°")
                                .font(.system(size: 9, weight: .semibold, design: .monospaced))
                                .foregroundStyle(.orange)
                        }
                    }
                } else {
                    Text("—")
                        .font(.system(size: 11, weight: .medium, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.18))
                }

                Spacer(minLength: 2)

                // Bottom-edge glowing LED pill (matching physical B810i bay LED slit)
                LEDBarSlit(state: bay.led, pulse: pulse)
                    .padding(.horizontal, 8)
                    .padding(.bottom, 8)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(
                ZStack {
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(bay.isPopulated ? GortPalette.sledFace : GortPalette.sledEmpty)
                    if bay.isPopulated {
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(
                                LinearGradient(
                                    colors: [.clear, bayAmbientTint],
                                    startPoint: .top,
                                    endPoint: .bottom
                                )
                            )
                    }
                }
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(
                        isSelected
                            ? Color.accentColor
                            : (isHovered ? .white.opacity(0.28) : .white.opacity(bay.isPopulated ? 0.11 : 0.05)),
                        lineWidth: isSelected ? 2 : 1
                    )
            )
            .scaleEffect(isHovered && !isSelected ? 1.012 : 1.0)
            .animation(.easeOut(duration: 0.12), value: isHovered)
        }
        .buttonStyle(.plain)
        .onHover { hovering in
            isHovered = hovering
        }
        .help(bay.isPopulated
              ? "Bay \(bay.id + 1): \(bay.manufacturer.isEmpty ? bay.model : bay.manufacturer) (\(capacityLabel)) — \(bay.led.rawValue)"
              : "Bay \(bay.id + 1): Empty")
        .accessibilityLabel(bay.isPopulated
                            ? "Bay \(bay.id + 1), \(capacityLabel), \(bay.led.rawValue)"
                            : "Bay \(bay.id + 1), Empty")
    }
}

// MARK: - Bottom-Edge Horizontal LED Slit

private struct LEDBarSlit: View {
    let state: GortLEDState
    let pulse: Bool

    private var activeColor: Color {
        if state == .yellowGreenFlash && pulse {
            return GortPalette.ledColor(.green)
        }
        return GortPalette.ledColor(state)
    }

    private var isFlashing: Bool {
        state == .redFlash || state == .yellowGreenFlash
    }

    var body: some View {
        Capsule(style: .continuous)
            .fill(activeColor)
            .frame(height: 5)
            .opacity(isFlashing && pulse ? 0.30 : 1.0)
            .shadow(
                color: state == .empty ? .clear : activeColor.opacity(0.9),
                radius: isFlashing ? 6 : 4
            )
    }
}

// MARK: - Miniature Sidebar Chassis Thumbnail

/// Compact live B810i front-panel thumbnail for the sidebar footer, mirroring the
/// physical 8 bay LEDs and 10-LED capacity column at a glance.
struct MiniChassisPreview: View {
    let snapshot: GortSnapshot

    private var sortedBays: [ESADriveBay] {
        snapshot.bays.sorted { $0.id < $1.id }
    }

    var body: some View {
        VStack(spacing: 6) {
            HStack(spacing: 6) {
                // 8 miniature vertical bays
                HStack(spacing: 3) {
                    ForEach(sortedBays.prefix(8)) { bay in
                        miniBayTile(bay)
                    }
                }

                // Right-side miniature blue LED stack
                miniCapacityLEDStack
            }
            .padding(8)
            .background(
                LinearGradient(
                    colors: [GortPalette.chassisTop, GortPalette.chassisBottom],
                    startPoint: .top,
                    endPoint: .bottom
                ),
                in: RoundedRectangle(cornerRadius: 8, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .strokeBorder(.white.opacity(0.12), lineWidth: 1)
            )

            HStack {
                Text(snapshot.settings.name)
                    .font(.caption2.weight(.semibold))
                    .lineLimit(1)
                Spacer()
                Text("\(GortFormat.percentage(snapshot.capacity.usedFraction)) used")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func miniBayTile(_ bay: ESADriveBay) -> some View {
        let ledColor = GortPalette.ledColor(bay.led)
        return VStack(spacing: 0) {
            Spacer(minLength: 0)
            RoundedRectangle(cornerRadius: 1, style: .continuous)
                .fill(ledColor)
                .frame(height: 3)
                .shadow(
                    color: bay.led == .empty ? .clear : ledColor.opacity(0.8),
                    radius: 2
                )
        }
        .padding(2)
        .frame(maxWidth: .infinity)
        .frame(height: 34)
        .background(
            RoundedRectangle(cornerRadius: 2.5, style: .continuous)
                .fill(bay.isPopulated ? Color.white.opacity(0.08) : Color.white.opacity(0.02))
        )
    }

    private var miniCapacityLEDStack: some View {
        VStack(spacing: 1.5) {
            ForEach((0..<10).reversed(), id: \.self) { idx in
                let isLit = idx < snapshot.litCapacityLEDCount
                RoundedRectangle(cornerRadius: 0.75, style: .continuous)
                    .fill(isLit ? GortPalette.capacityBlue : Color.white.opacity(0.12))
                    .frame(width: 3, height: 2)
            }
        }
    }
}

// MARK: - Glowing Front-Panel LED Indicator

/// Renders a solid or pulsing circular status LED matching the B810i's optics.
struct LEDOrb: View {
    let state: GortLEDState
    let pulse: Bool
    var size: CGFloat = 10

    private var activeColor: Color {
        if state == .yellowGreenFlash && pulse {
            return GortPalette.ledColor(.green)
        }
        return GortPalette.ledColor(state)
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
