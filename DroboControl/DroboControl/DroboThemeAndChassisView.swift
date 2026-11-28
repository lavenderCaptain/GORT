//
//  DroboThemeAndChassisView.swift
//  DroboControl
//
//  Photorealistic dark anodized-aluminum B810i 8-bay chassis visualization
//  with glowing drive status LEDs, 10-step Drobo blue capacity bar, and
//  interactive bay selection.
//

import SwiftUI
import DroboKit

enum DroboPalette {
    static func ledColor(_ state: DroboLEDState) -> Color {
        switch state {
        case .green: return Color(red: 0.16, green: 0.88, blue: 0.44)
        case .yellow: return Color(red: 1.00, green: 0.76, blue: 0.14)
        case .yellowGreenFlash: return Color(red: 0.72, green: 0.92, blue: 0.20)
        case .red, .redFlash: return Color(red: 1.00, green: 0.24, blue: 0.26)
        case .empty: return Color.white.opacity(0.10)
        case .gray: return Color.white.opacity(0.24)
        }
    }

    static let capacityBlue = Color(red: 0.14, green: 0.62, blue: 1.00)
    static let chassisTop = Color(red: 0.14, green: 0.15, blue: 0.18)
    static let chassisBottom = Color(red: 0.08, green: 0.09, blue: 0.11)
    static let sledFace = Color(red: 0.17, green: 0.18, blue: 0.22)
}

struct B810iChassisCard: View {
    let snapshot: DroboSnapshot
    @Binding var selectedBayID: Int?
    @State private var pulse = false

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            // Top header bar inside chassis card
            HStack(alignment: .firstTextBaseline) {
                HStack(spacing: 10) {
                    LEDOrb(state: snapshot.status.overallLED, pulse: pulse, size: 11)
                    Text(snapshot.settings.name)
                        .font(.system(.title3, design: .rounded, weight: .semibold))
                    Text("B810i")
                        .font(.caption.weight(.bold))
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(.white.opacity(0.08), in: Capsule())
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Text("SN \(snapshot.serialNumber)  •  FW \(snapshot.firmware.displayVersion)")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
            }

            // Physical B810i 8-bay horizontal sleds (2 columns x 4 rows, matching B800i/B810i bezel)
            VStack(spacing: 12) {
                let leftColumn = snapshot.bays.filter { $0.id < 4 }
                let rightColumn = snapshot.bays.filter { $0.id >= 4 && $0.id < 8 }

                HStack(spacing: 14) {
                    VStack(spacing: 9) {
                        ForEach(leftColumn) { bay in
                            DriveSledButton(
                                bay: bay,
                                isSelected: selectedBayID == bay.id,
                                pulse: pulse
                            ) {
                                withAnimation(.snappy(duration: 0.2)) {
                                    selectedBayID = bay.id
                                }
                            }
                        }
                    }
                    VStack(spacing: 9) {
                        ForEach(rightColumn) { bay in
                            DriveSledButton(
                                bay: bay,
                                isSelected: selectedBayID == bay.id,
                                pulse: pulse
                            ) {
                                withAnimation(.snappy(duration: 0.2)) {
                                    selectedBayID = bay.id
                                }
                            }
                        }
                    }
                }

                // Bottom bezel: Power indicator + 10-segment Drobo blue capacity bar + Activity LED
                HStack(spacing: 16) {
                    HStack(spacing: 6) {
                        Circle()
                            .fill(Color(red: 0.18, green: 0.86, blue: 0.44))
                            .frame(width: 7, height: 7)
                            .shadow(color: .green.opacity(0.7), radius: 4)
                        Text("PWR")
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundStyle(.white.opacity(0.55))
                    }

                    Spacer()

                    // 10-step physical blue LED capacity bar
                    HStack(spacing: 6) {
                        ForEach(0..<10, id: \.self) { idx in
                            let isLit = idx < snapshot.litCapacityLEDCount
                            RoundedRectangle(cornerRadius: 2, style: .continuous)
                                .fill(isLit ? DroboPalette.capacityBlue : Color.white.opacity(0.10))
                                .frame(width: 18, height: 6)
                                .shadow(
                                    color: isLit ? DroboPalette.capacityBlue.opacity(0.85) : .clear,
                                    radius: 5
                                )
                        }
                    }

                    Spacer()

                    Text("\(Int((snapshot.capacity.usedFraction * 100).rounded()))% LED BAR")
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.55))
                }
                .padding(.horizontal, 12)
                .padding(.top, 6)
            }
            .padding(18)
            .background(
                LinearGradient(
                    colors: [DroboPalette.chassisTop, DroboPalette.chassisBottom],
                    startPoint: .top,
                    endPoint: .bottom
                ),
                in: RoundedRectangle(cornerRadius: 16, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .strokeBorder(.white.opacity(0.12), lineWidth: 1)
            )
            .shadow(color: .black.opacity(0.32), radius: 14, y: 6)
        }
        .onAppear {
            withAnimation(.easeInOut(duration: 0.85).repeatForever(autoreverses: true)) {
                pulse = true
            }
        }
    }
}

struct DriveSledButton: View {
    let bay: ESADriveBay
    let isSelected: Bool
    let pulse: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 12) {
                // Bay number + glowing physical LED bar
                Text("\(bay.id + 1)")
                    .font(.system(size: 11, weight: .bold, design: .monospaced))
                    .foregroundStyle(.white.opacity(0.50))
                    .frame(width: 14, alignment: .trailing)

                LEDOrb(state: bay.led, pulse: pulse, size: 9)

                if bay.isPopulated {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(bay.manufacturer.isEmpty ? "Disk Drive" : bay.manufacturer)
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(.white.opacity(0.92))
                                .lineLimit(1)
                            if bay.diskKind == .ssd {
                                Text("SSD TIER")
                                    .font(.system(size: 9, weight: .heavy, design: .rounded))
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 1.5)
                                    .background(Color.cyan.opacity(0.22), in: Capsule())
                                    .foregroundStyle(.cyan)
                            }
                        }
                        HStack(spacing: 8) {
                            Text(DroboFormat.exactTerabytes(bay.physicalCapacity))
                                .font(.system(size: 11, weight: .medium, design: .monospaced))
                                .foregroundStyle(.white.opacity(0.65))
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
                    Text("Empty Drive Bay")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.white.opacity(0.32))
                }

                Spacer(minLength: 4)

                // Brushed sled latch detail
                RoundedRectangle(cornerRadius: 3, style: .continuous)
                    .fill(.white.opacity(bay.isPopulated ? 0.12 : 0.04))
                    .frame(width: 6, height: 26)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(bay.isPopulated ? DroboPalette.sledFace : Color.black.opacity(0.28))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(
                        isSelected ? Color.accentColor : .white.opacity(bay.isPopulated ? 0.10 : 0.05),
                        lineWidth: isSelected ? 1.8 : 1
                    )
            )
        }
        .buttonStyle(.plain)
    }
}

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
                color: state == .empty ? .clear : activeColor.opacity(0.90),
                radius: (state == .redFlash || state == .yellowGreenFlash) ? 6 : 4
            )
    }
}
