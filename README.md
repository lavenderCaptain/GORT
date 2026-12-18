# GORT

An open monitor and control stack for the **Drobo B810i** iSCSI SAN array — no vendor kernel extensions, no root daemon, no Reduced Security, no changes to Apple's security posture.

**Why the name?** *Gort* is the name the B810i firmware itself uses for its management protocol: every frame on the dedicated MGMT port (TCP 5001) begins with the 8-byte magic `GORTMGMT` ("Gort" + "management"). The name is internal to the firmware — no expansion or origin is documented anywhere in the firmware, the vendor documentation, or the public record. We named the project after the thing we're talking to.

## What's in the box

| Component | What it is |
|---|---|
| `GortControl/` | macOS SwiftUI dashboard app (`GortControl`): overview, drive/health views, extended telemetry cards, volume & settings management, plus a menu-bar helper (`GortMenuHelper`) |
| `GortControl/GortKit` | Swift library: `GORTMGMT` 47-byte TCP framing, ESA login cipher, SCSI mode-page decode/encode, and a **read-only safe-mode gate** (writes are refused by default) |
| `GortControl/gortctl` | CLI: `discover` (UDP 5002 DRINETTM broadcast), `status --host … --json`, `status --demo` |
| `GortSim/` | Standalone SwiftPM byte-exact B810i simulator (`GortSimKit`, `gortsim`): UDP 5002 discovery, TCP 5001 `GORTMGMT`, iSCSI data plane, and HTTP fault-injection control |
| `core/` | C++ port of the ESA cipher + CDB builders (`gort_esa` / `gort::esa`, CMake, unit-tested) |
| `local-scsi/` | C probe clients and a DriverKit dext (`GortLocalSCSIDriver`) for local SCSI (in progress) |
| `analysis/` | Our protocol notes: sub-page matrix, iSCSI/local-SCSI/TM-socket references, ecmd vocabulary, conformance vectors, probe scripts |

## Protocol coverage (B810i, firmware 2.0.1 era)

| Page | Meaning | Status |
|---|---|---|
| `0x04` | LUN/volume settings (v1) | ✅ read path live-verified; write CDB byte-exact (gated behind safe mode by default). Note: this page only carries protected-pool LUNs — the complete list lives on `0x83` |
| `0x83` | `getLUNsInfoEx2` — the authoritative volume list, via the `0xea` sysop CDB (paged batches) | ✅ byte-exact vs. two live units; decoded names, IQNs, thin-provision sentinel, connected initiators |
| `0x33` | System telemetry (512 metrics) | ✅ byte-exact vs. two live units |
| `0x34` | Drive-level telemetry | ✅ byte-exact vs. two live units |
| `0x80` | Event log (ESAEventMessages mode page) | ⚠️ decoded, but **gated OFF** — B810i fw 2.0.1 hangs on it (live-verified on both units, same as `0x07`/`0x0b`) |
| `0x22` | User event log — via the `0xea` sysop CDB, **not** a mode page | ✅ implemented via `0xea` sysop streaming (`UserEventTranslator`) |

Decodes are pinned byte-for-byte to live captures (uptime, counters, and layout) in the conformance test suite, plus synthetic offset-proving vectors — so a regression in the framing math fails tests even with no hardware on the network.

## Safety model

- **Read-only by default.** `GortTCPTransport` / `GortSession` has an explicit safe-mode gate; the default transport refuses any non-read operation.
- The 0x80 page is off behind an explicit, documented flag — it takes a live B810i down when probed.
- Everything here talks to hardware **you own, on your network, over its documented management port**.

## Building

- **App / CLI / tests:** open `GORT.xcworkspace` (or `GortControl/GortControl.xcodeproj`) in Xcode (macOS, Swift 6). Run `GortKitTests` for the full conformance suite.
- **Universal DMG package:** `./scripts/package-dmg.sh <version>` builds `GortControl.app` (embedding `GortMenuHelper.app`) + `gortctl` (`arm64` + `x86_64`) into `dist/GortControl-<version>.dmg`.
- **Simulator:** `swift test --package-path GortSim` (or `swift run --package-path GortSim gortsim`).
- **C++ core:** `cmake -S core -B core/build && cmake --build core/build && ctest --test-dir core/build`
- **Demo without hardware:** `gortctl status --demo` renders every dashboard section from pinned synthetic data.

## Status & direction

Working toward: GUI visual polish, simulator fidelity, and broader live-probe coverage of the remaining sub-pages (each new page lands *tests-first*, pinned to live captures, and read-only by default).

## Disclaimer

This is an independent implementation of the B810i management protocol for use with hardware the operator owns. It contains **no** Drobo/Data Robotics code, firmware, decompilation output, or trademarks, and redistributes none. "Drobo" and "B810i" are used descriptively to identify the target hardware. Not affiliated with, or endorsed by, any Drobo rights holder. This is not legal advice.
