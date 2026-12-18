// swift-tools-version:5.9
//
// GortSim — a byte-exact B810i simulator.
//
// Reuses the self-contained GortKit codecs (GORTMGMT framing, ESA CDB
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
    name: "GortSim",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "GortSimKit", targets: ["GortSimKit"]),
        .executable(name: "gortsim", targets: ["gortsim"]),
    ],
    targets: [
        .target(
            name: "GortSimKit",
            path: "Sources/GortSimKit"
        ),
        .executableTarget(
            name: "gortsim",
            dependencies: ["GortSimKit"],
            path: "Sources/gortsim"
        ),
        .testTarget(
            name: "GortSimTests",
            dependencies: ["GortSimKit"],
            path: "Tests/GortSimTests"
        ),
    ]
)
