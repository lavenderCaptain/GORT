# GORT

An open, read-only monitor and control stack for the **Drobo B810i** iSCSI SAN array — no vendor kernel extensions, no root daemon, no Reduced Security, no changes to Apple's security posture.

**Why the name?** *Gort* is the name the B810i firmware itself uses for its management protocol: every frame on the dedicated MGMT port (TCP 5001) begins with the 8-byte magic `GORTMGMT` ("Gort" + "management"). The name is Drobo's internal one — no expansion or origin is documented anywhere in the firmware, the vendor documentation, or the public record. We named the project after the thing we're talking to.

## What's in the box

| Component | What it is |
|---|---|
| `DroboControl/` | macOS SwiftUI dashboard app: overview, drive/health views, extended telemetry cards, plus a menu-bar helper |
| `DroboControl/DroboKit` | Swift library: `GORTMGMT` 47-byte TCP framing, ESA login cipher, SCSI mode-page decode, and a **read-only safe-mode gate** (writes are refused by default) |
| `DroboControl/droboctl` | CLI: `discover` (UDP 5002 DRINETTM broadcast), `status --host … --json`, `status --demo` |
| `core/` | C++ port of the ESA cipher + CDB builders (CMake, unit-tested) |
| `drobo/` | C probe clients and a DriverKit dext for local SCSI (in progress) |
| `analysis/` | Our protocol notes: sub-page matrix, iSCSI/local-SCSI/TM-socket references, ecmd vocabulary, conformance vectors, probe scripts |

## Protocol coverage (B810i, firmware 2.0.1 era)

| Page | Meaning | Status |
|---|---|---|
| `0x04` | LUN/volume settings (v1) | ✅ read path live-verified; write CDB byte-exact but **never issued** (safe mode is the default). Note: this page only carries protected-pool LUNs — the complete list lives on `0x83` |
| `0x83` | `getLUNsInfoEx2` — the authoritative volume list, via the `0xea` sysop CDB (paged batches) | ✅ byte-exact vs. two live units; decoded names, IQNs, thin-provision sentinel, connected initiators |
| `0x33` | System telemetry (512 metrics) | ✅ byte-exact vs. two live units |
| `0x34` | Drive-level telemetry | ✅ byte-exact vs. two live units |
| `0x80` | Event log (ESAEventMessages mode page) | ⚠️ decoded, but **gated OFF** — B810i fw 2.0.1 hangs on it (live-verified on both units, same as `0x07`/`0x0b`) |
| `0x22` | User event log — via the `0xea` sysop CDB, **not** a mode page | 🚧 next: the only event-history route on this generation |

Decodes are pinned byte-for-byte to live captures (uptime, counters, and layout) in the conformance test suite, plus synthetic offset-proving vectors — so a regression in the framing math fails tests even with no Drobo on the network.

## Safety model

- **Read-only by default.** `DroboSession` has an explicit safe-mode gate; the default transport refuses any non-read operation.
- The 0x80 page is off behind an explicit, documented flag — it takes a live B810i down when probed.
- Everything here talks to hardware **you own, on your network, over its documented management port**.

## Building

- **App / CLI / tests:** open `DroboControl/DroboControl.xcodeproj` in Xcode (macOS, Swift 6). Run `DroboKitTests` for the full conformance suite.
- **C core:** `cmake -S core -B core/build && cmake --build core/build && ctest --test-dir core/build`
- **Demo without hardware:** `droboctl status --demo` renders every dashboard section from pinned synthetic data.

## Status & direction

Working toward: the 0x22 user event log, GUI visual polish, and broader live-probe coverage of the remaining sub-pages (each new page lands *tests-first*, pinned to live captures, and read-only).

## Disclaimer

This is an independent implementation of the B810i management protocol for use with hardware the operator owns. It contains **no** Drobo/Data Robotics code, firmware, decompilation output, or trademarks, and redistributes none. "Drobo" and "B810i" are used descriptively to identify the target hardware. Not affiliated with, or endorsed by, any Drobo rights holder. This is not legal advice.
