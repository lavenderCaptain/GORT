# GORT

An open monitor and control stack for the **Drobo B810i** iSCSI SAN array — no vendor kernel extensions, no root daemon, no Reduced Security, no changes to Apple's security posture.

**Why the name?** *Gort* is the name the B810i firmware itself uses for its management protocol: every frame on the dedicated MGMT port (TCP 5001) begins with the 8-byte magic `GORTMGMT` ("Gort" + "management"). The name is internal to the firmware — no expansion or origin is documented anywhere in the firmware, the vendor documentation, or the public record. We named the project after the thing we're talking to.

## What's in the box

| Component | What it is |
|---|---|
| `GortControl/` | macOS SwiftUI dashboard app (`GortControl`): status/bezel overview, drive/health & performance views, capacity/BeyondRAID breakdown, volumes management, events log, settings & tools, plus a menu-bar helper (`GortMenuHelper`) |
| `GortControl/GortKit` | Swift library: `GORTMGMT` 47-byte TCP framing, ESA login cipher, SCSI mode-page & `0xea` sysop codecs, UDP 5002 + TCP callback discovery, and a **read-only safe-mode gate** (writes are refused by default) |
| `GortControl/gortctl` | CLI: `discover` (UDP 5002 DRINETTM broadcast + TCP callback), `status --host … [--port …] --json`, `status --demo`, `probe` |
| `GortSim/` | Standalone SwiftPM byte-exact B810i simulator (`GortSimKit`, `gortsim`): UDP 5002 discovery, TCP 5001 `GORTMGMT`, iSCSI data plane, persistent JSON state + disk store, and HTTP fault-injection control |
| `core/` | C++ port of the ESA cipher + CDB builders (`gort_esa` / `gort::esa`, CMake, unit-tested) |
| `local-scsi/` | C probe clients and a DriverKit dext (`GortLocalSCSIDriver`) for local SCSI (in progress) |
| `analysis/` | Protocol notes: sub-page matrix, LUN sizing analysis, iSCSI/local-SCSI/TM-socket references, ecmd vocabulary, firmware 2.0.1 inventory, discovery captures, and probe scripts |

## Protocol coverage (B810i, firmware 2.0.1 era)

| Page / Op | Meaning | Status |
|---|---|---|
| `0x04` (SENSE) | LUN/volume summary (v1) | ✅ read path live-verified (returns protected-pool LUN 0 summary only; `MODE SELECT 0x04` is rejected `0x05/0x24` on fw 2.0.1 — authoritative volumes live on `0x83`) |
| `0xea 0x83` / `0x84` | `getLUNsInfoEx2` & `getLunInitiatorExtra` | ✅ byte-exact vs. two live units; paged names, IQNs, `uniqueID`s, thin-provision capacities, connected initiators |
| `0xea 0x20`/`0x12`/`0x13`/`0x10` | Volume create, delete, partition/format/label | ✅ implemented (`addVolume`, `deleteVolume`, `partitionFormatESA`); end-to-end verified against `GortSim` |
| `0x55 0x0d` / `0x0b` / `0x0c` | Volume rename, single-initiator access, OS used-capacity push | ✅ implemented; end-to-end verified against `GortSim` |
| `0x32` | `ESANetworkInterfaces` (Port 1 & Port 2 IP/mask/gateway/MTU) | ✅ authoritative read & write path (fw 2.0.1 ignores network bytes on `0x31`) |
| `0x30` / `0x31` | Alert thresholds, scrub policy, dual-disk redundancy, spin-down | ✅ live-verified read; write path (`0x31` bit `0x2` spin-down toggle) verified against `GortSim` |
| `0x33` / `0x34` | `ESASystemInfo` (uptime & controller temp) & `ESASystemPerformance` (IOPS, R/W throughput, SSD tier IOPS) | ✅ byte-exact vs. live captures |
| `0x35`–`0x38` | `SlotInfo2` (bay temp, RPM, HDD/SSD, serial), PSU, fan, controller | ✅ live-verified read paths |
| `0x80` / `0x07` / `0x0b` (SENSE) | Legacy `ESAEventMessages`, `ESALUNInfo2`, `ESASetSingleInitiator` MODE SENSE | ⚠️ gated OFF — B810i fw 2.0.1 rejects (`0x05/0x24`) or hangs (`0x07`/`0x0b`/`0x80`) on MODE SENSE (VPD `0x80` serial still works) |
| `0xea 0x22` | User event log streaming (`UserEventTranslator`) | ✅ implemented & live-verified |
| `0xea 0x06`/`0x18`/`0x21`/`0x03`/`0x17`/`0x0d`/`0x02`/`0x0f` | Blink LEDs, dim level, restart, power-off+standby, factory wipe, global LUN resize | ✅ implemented (safety-gated in `GortClient`; `0x02`/`0x0f` excluded from main UI) & verified over loopback TCP against `GortSim` |

Decodes are pinned byte-for-byte to live captures in the conformance test suite (`GortControl/GortKitTests` and `GortSim/Tests/GortSimTests`), plus synthetic offset-proving vectors and full loopback TCP E2E tests against `GortSim` — so protocol or framing regressions fail tests without touching real hardware.

## Safety model

- **Read-only by default.** `GortTCPTransport` and `SimulatedB810iTransport` have an explicit safe-mode gate (`isReadOnlyMode = true`); every `dataOut` / mutating `0xea` sysop is refused until explicitly unlocked for the session.
- Hanging MODE SENSE pages (`0x07`, `0x0b`, `0x80`) are gated off behind an explicit opt-in flag (`allowKnownHangingPages`).
- Destructive whole-array operations (`0xea 0x02` `formatAllVolumes`, `0xea 0x0f` `resizeLUNs`) are kept out of the GUI and never target real units automatically.
- Everything here talks to hardware **you own, on your network, over its documented management port**.

## Building

- **App / CLI / tests:** open `GORT.xcworkspace` (or `GortControl/GortControl.xcodeproj`) in Xcode (macOS, Swift 6). Run `GortKitTests` for the full conformance + loopback simulator E2E suite.
- **Universal DMG package:** `./scripts/package-dmg.sh <version>` builds `GortControl.app` (embedding `GortMenuHelper.app`) + `gortctl` (`arm64` + `x86_64`) into `dist/GortControl-<version>.dmg`.
- **Simulator:** `swift test --package-path GortSim` (or `swift run --package-path GortSim gortsim --bind 127.0.0.1`).
- **C++ core:** `cmake -S core -B core/build && cmake --build core/build && ctest --test-dir core/build`
- **Demo without hardware:** `gortctl status --demo` renders every dashboard section from pinned synthetic data.

## Status & direction

Implemented: live-verified read telemetry, full macOS SwiftUI dashboard + menu-bar helper, read-only safe-mode gating, standalone `gortsim` simulator with HTTP fault injection, and simulator-verified write & lifecycle operations. Next: selective non-destructive validation by the operator on real hardware.

## Disclaimer

This is an independent implementation of the B810i management protocol for use with hardware the operator owns. It contains **no** Drobo/Data Robotics code, firmware, decompilation output, or trademarks, and redistributes none. "Drobo" and "B810i" are used descriptively to identify the target hardware. Not affiliated with, or endorsed by, any Drobo rights holder. This is not legal advice.
