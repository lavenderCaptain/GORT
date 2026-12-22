# B810i Firmware Sub-Page Matrix (fw 2.0.1)

Live-verified (read-only) against two B810i units at `192.168.2.3` / `192.168.2.4`
(serial `DRA184801C00172`, firmware 2.0.1) over the native TCP 5001 `GORTMGMT`
management channel, plus offline call-graph verification from `release.B810i.2-0-1.tdf`
(`/sbin/iscsiTgt` + VxWorks ELF). No vendor kexts involved.

Companion docs:

- `tm_socket_protocol_ref.md` — `DRINETTM` / `DRIDDSVC` socket framing (from `DDService64d`)
- `iscsi_protocol_ref.md` — iSCSI/login/cipher details
- `local_scsi_protocol_ref.md` — SCSI command set (CDBs) behind the `GORTMGMT` transport
- `lun_sizing_and_resize.md` — proof that LUN sizes are creation-time ceilings (`0xea 0x12`/`0x13`/`0x0f`)

## 1. Transport: GORTMGMT TCP 5001

- 47-byte (`0x2f`) fixed header framing; `"GORTMGMT"` magic, version `0x0001`.
- Login request (`[8]=0x00`) carries a NUL-terminated client ID string; the daemon
  responds with a 47-byte header (`[8]=0x80`, status `[10]=0x00`).
- SCSI CDBs (`0x5a` MODE SENSE 10, `0x55` MODE SELECT 10, `0x12` INQUIRY, and the
  vendor `0xea` system-operation CDB) ride in `0x03` frames (`[12]=0x02` data-in /
  `0x01` data-out).
- **Response `0x83` status quirk:** on SCSI command replies (`resp[8] == 0x83`),
  the SCSI status byte is at **`resp[11]`** (not `[10]`), total transfer length
  is BE32 at `[0x0f]`, and sense length is BE32 at `[0x1b]` (14-byte fixed
  sense `70 00 key 00 00 00 00 06 00 00 00 00 asc ascq`).
- **Read timeout:** the client enforces a per-read timeout because legacy
  hanging sub-pages do not answer on fw 2.0.1.

## 2. Mode sub-page status (`0x5a` MODE SENSE 10 & `0x55` MODE SELECT 10)

| Sub-page | Name (ESA) | MODE SENSE (`0x5a`) | MODE SELECT (`0x55`) | Notes |
|---:|---|:---:|:---:|---|
| `0x01` | `ESAConfigurationInfo` | ✅ answers (`0x1c`) | ❌ `0x05/0x24` | `maxSlotCount`, `maxLUNCount` (`0x00` = 256), `maxLUNSize` |
| `0x02` | `ESACapacityInfo` | ✅ answers (`0x48`) | ❌ `0x05/0x24` | protected / PT free, used, total BE64s |
| `0x03` | `ESASlotInfo` | ✅ answers | ❌ `0x05/0x24` | 8 bays; **`0x48`-byte** records (not `0x44`) |
| `0x04` | `ESALUNInfo` (v1) | ✅ answers (`0x9d`) | ❌ `0x05/0x24` | Protected-pool LUN 0 summary only; authoritative LUNs live on `0xea 0x83` |
| `0x05` | `ESASystemSettings` | ✅ answers (`0x2a`) | ✅ sets name/time/TZ | Requires formatted disk pack to rename array |
| `0x06` | `ESAProtocolVersion` | ✅ answers (`0x06`) | ❌ `0x05/0x24` | major/minor (`2.1`) |
| `0x07` | `ESALUNInfo2` (v2) | ⛔ hangs / `0x05/0x24` | ❌ `0x05/0x24` | Gated OFF; replaced by `0xea 0x83` |
| `0x08` | `ESAFirmwareInfo` | ✅ answers (`0x13a`) | ❌ `0x05/0x24` | `2.0.1`, build, release date, arch, feature flags |
| `0x09` | `ESAStatusInfo` | ✅ answers (`0x18`) | ❌ `0x05/0x24` | status bitflags (incl. capacity thresholds), `relayoutCount` |
| `0x0a` | `ESASetCHAP` | ❌ `0x05/0x24` | ✅ sets CHAP secret | Write-only; `slice[5]` is `lunID`, XOR-ciphered secret |
| `0x0b` | `ESASetSingleInitiator` | ⛔ hangs / `0x05/0x24` | ✅ sets per-LUN lock | Write-only; `slice[4]==1`, `slice[5]=lunID`, `slice[6]=enforce` |
| `0x0c` | `ESASetUsedCapacity` | ❌ `0x05/0x24` | ✅ sets OS used bytes | Write-only; `slice[4]==1`, `[0x0b]` records keyed by `(lunID, uniqueID)` |
| `0x0d` | `ESASetLUNName` | ❌ `0x05/0x24` | ✅ renames LUN | Write-only; `slice[5]=lunID`, NUL-padded name |
| `0x10` | `SnapshotInfo` | ❌ `0x05/0x24` | ❌ `0x05/0x24` | Not active on B810i fw 2.0.1 |
| `0x11` | `DiskPackInfo` | ✅ answers | ❌ `0x05/0x24` | Disk pack metadata |
| `0x12` | `ISCSIAdminSet` | ❌ `0x05/0x24` | ✅ sets admin user/pass | Write-only admin account setter (`ESACipher` obfuscated) |
| `0x14` | `ISCSIAdminLogin` | ❌ `0x05/0x24` | ✅ verifies admin login | Write-only admin credential check |
| `0x15` | `LUNMappingInfo` | ✅ answers (`0x21`) | ❌ `0x05/0x24` | `HAManager::GetLunIdentity` (`[5]=lunID`, `[6..7]=uniqueID`) |
| `0x30` | `ESAOptions` | ✅ answers | ✅ sets alerts/scrub | Yellow/red thresholds & background scrub |
| `0x31` | `ESAOptions2` | ✅ answers | ✅ redundancy/spindown | **Network bytes ignored by fw 2.0.1**; bit `0x2` toggles spin-down |
| `0x32` | `ESANetworkInterfaces` | ✅ answers (4 slots) | ✅ configures Port 1/2 | Authoritative iSCSI Portal 1 & 2 IP/mask/gateway/MTU |
| `0x33` | `ESASystemInfo` | ✅ answers (`0x14`) | ❌ `0x05/0x24` | `[8..11]` uptime (s), `[12..15]` controller temp (°C) |
| `0x34` | `ESASystemPerformance` | ✅ answers (`0x1c`) | ❌ `0x05/0x24` | `iops`, `readThroughput`, `writeThroughput`, `tierIops` |
| `0x35` | `ESASlotInfo2` | ✅ answers | ❌ `0x05/0x24` | Per-bay HDD/SSD kind, RPM code (`×200`), temp, firmware, serial |
| `0x36`–`0x38` | Power / Fan / Controller | ✅ answers | ❌ `0x05/0x24` | PSU, cooling fan, controller card telemetry |
| `0x80` | `ESAEventMessages` | ⛔ hangs / `0x05/0x24` | ❌ `0x05/0x24` | Mode page `0x7a/0x80` gated OFF (use VPD `0x80` for serial; use `0xea 0x22` for logs) |
| `0x82` | `KernelInterface` | ✅ GOOD (empty) | ❌ `0x05/0x24` | Firmware `HAManager::modeSense` no-op |

## 3. Verified page & sysop highlights

### 3.1 LUN v1 page (`0x04`) vs `0xea 0x83` (`getLUNsInfoEx2`)

- `0x04` (`0x9d` bytes = `4` header + `1` count + `8 × 0x13` slots) only surfaces
  slot 0 with protected-pool total capacity on B810i fw 2.0.1.
  `ESAModePageCodec.parseLUNInfo` clamps declared slot counts and drops all-zero
  records (pinned in `GortKitTests/LiveFirmwareConformanceTests.swift`).
- Authoritative volume state comes from `0xea 0x83` (`getLUNsInfoEx2`, paged via
  `CDB[4]=start`, `CDB[9]=versionSel`), followed by `0xea 0x84`
  (`getLunInitiatorExtra`) when active initiators are present.

### 3.2 Vendor sysops (`0xea`) implemented & simulator-verified

| Op | Name | Direction | Purpose |
|---:|---|---|---|
| `0x02` | `formatESA` | Data-Out / No-data | Destructive factory wipe (`cleardiskArray`); gated in `GortClient`, excluded from UI |
| `0x03` | `restartESA` | No-data | Soft controller restart |
| `0x06` | `identifyESA` | No-data | Blink front-panel LEDs |
| `0x0b` | `setUsedCapacity` | Data-Out | Push OS-reported used bytes per LUN |
| `0x0d` | `standbyESA` | No-data | Enter standby (`0x02/0x04` sense rejects subsequent `0x3a`/`0xea` until out-of-band wake) |
| `0x0f` | `resizeLUNs` | Data-Out (4 B) | Destructive global uniform-LUN repartition (TiB); gated in `GortClient`, excluded from UI |
| `0x10` | `partitionFormatESA` | Data-Out | Format (`op=1`) or label/rename (`op=3`) a LUN |
| `0x12` | `createLUN` | Data-Out (12 B) | Provision new LUN (`maxCap`, `lunID` hint, `uniqueID` from `0x20`) |
| `0x13` | `deleteLUN` | Data-Out (4 B) | De-provision LUN (`payload[2]=lunID` on fw 2.0.1) |
| `0x17` | `powerOffESA` | No-data | Arm controller power off (paired with `0x0d` 500 ms later) |
| `0x18` / `0x21` | `setDimLevel` / `getDimLevel` | Data-Out / Data-In | Front-panel LED brightness (`1...10`, clamped) |
| `0x20` | `getNextUniqueLUNID` | Data-In (2 B) | Allocate next unique LUN ID |
| `0x22` | `userEventLog` | Data-In | Stream text user event log records |
| `0x83` / `0x84` | `getLUNsInfoEx2` / `getLunInitiatorExtra` | Data-In | Extended LUN list, names, IQNs, active initiators |

### 3.3 Serial / firmware

- VPD page `0x80` (`INQUIRY 12 01 80`): `DRA184801C00172`
- `0x08` firmware info: `2.0.1`

## 4. UDP 5002 discovery + TCP callback

- **Probe (verified 306-byte `0x132` layout):** `DRINETTM` magic at `0x00`, host
  IPv4 BE32 at `0x08`, TCP callback port BE16 at `0x0c`, `0x36` BE32 at `0x0e`,
  service ID (`GortControl-macOS` / host ID) at `0x12`, initiator name at `0x32`.
  Pinned in `GortKitTests/DiscoveryConformanceTests.swift`.
- **Device reply (live-verified byte-for-byte):** the B810i connects back over
  TCP to the probe's `(sourceIP, callbackPort)` and sends a **310-byte (`0x136`)
  `GORTMGMT` packet** (`DiscoveryBuilder`, pinned in
  `GortSim/Tests/GortSimTests/DiscoveryAndAcceptanceTests.swift` against
  `analysis/captures/real_192.168.2.3.bin`).

## 5. Client safety model

- **Read-Only Safe Mode is ON by default** on both `GortTCPTransport` and
  `SimulatedB810iTransport`; every `dataOut` (`0x55`, `0xea`) and mutating `0xea`
  no-data sysop is rejected in software (`ESAError.writeBlockedInReadOnlyMode`)
  until explicitly unlocked for the session.
- Hanging MODE SENSE pages (`0x07`, `0x0b`, `0x80`) remain gated off by default
  (`GortClient.allowKnownHangingPages = false`).
