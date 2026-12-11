// swift-tools-version:5.9
//
// DroboSim — a byte-exact B810i simulator.
//
// Reuses the self-contained DroboKit codecs (GORTMGMT framing, ESA CDB
// builders, ESA mode-page parse/generate) and implements the *server* side of
// the two management planes:
//
//   * UDP 5002 discovery  (broadcast validate -> 310-byte device-info over TCP)
//   * TCP 5001 GORTMGMT   (login -> CDB dispatch -> byte-exact responses)
//
// Ground truth: analysis/decompiled_sim/device_behavior_spec.md (iscsiTgt +
// VxWorks kernel decompiles) and the live sub-page matrix.
import PackageDescription

let package = Package(
    name: "DroboSim",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "DroboSimKit", targets: ["DroboSimKit"]),
        .executable(name: "drobosim", targets: ["drobosim"]),
    ],
    targets: [
        .target(
            name: "DroboSimKit",
            path: "Sources/DroboSimKit"
        ),
        .executableTarget(
            name: "drobosim",
            dependencies: ["DroboSimKit"],
            path: "Sources/drobosim"
        ),
        .testTarget(
            name: "DroboSimTests",
            dependencies: ["DroboSimKit"],
            path: "Tests/DroboSimTests"
        ),
    ]
)
