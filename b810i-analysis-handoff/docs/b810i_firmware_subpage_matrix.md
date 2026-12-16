# B810i Firmware Sub-Page Matrix (fw 2.0.1)

Live-verified against two B810i units at `192.168.2.3` / `192.168.2.4`
(serial `DRA184801C00172`, firmware 2.0.1) on 2026-11-27/28, over the
native TCP 5001 GORTMGMT management channel. No vendor kexts involved.

Companion docs:

- `tm_socket_protocol_ref.md` — `DRINETTM` / `DRIDDSVC` socket framing (byte-exact, from DDService64d)
- `iscsi_protocol_ref.md` — iSCSI/login/cipher details
- `local_scsi_protocol_ref.md` — SCSI command set (CDBs) behind the GORTMGMT transport

## 1. Transport: GORTMGMT TCP 5001

- 47-byte fixed header framing; `"GORTMGMT"` magic, version `0x0001`.
- Login request carries the client ID (16 bytes); the daemon responds with a
  47-byte header (total transfer length at `[0x12]`, sense length at `[0x1e]`).
- SCSI CDBs (MODE SENSE 10 `0x5a`, MODE SELECT 10 `0x55`, INQUIRY, and the
  vendor `0xea` system-operation CDB) ride inside the framing as data-in/data-out.
- **Read timeout:** the client enforces a 5 s per-read timeout
  (`receiveExact`), because two sub-pages hang the firmware forever (below).

## 2. Mode sub-page status (MODE SENSE 10, sub-page byte = CDB `[3]`)

| sub-page | name (ESA) | B810i fw 2.0.1 | notes |
|---------:|------------|:--------------:|-------|
| `0x01` | ESAConfigurationInfo | ✅ answers | maxSlotCount, maxLUNCount, maxLUNSize |
| `0x02` | ESACapacityInfo | ✅ answers | protected/PT free/used/total BE64s |
| `0x03` | ESASlotInfo | ✅ answers | 8 bays; 0x44-byte records |
| `0x04` | **ESALUNInfo (v1)** | ✅ answers | **the LUN page this generation serves — 157 bytes** |
| `0x05` | ESASystemSettings | ✅ answers | name, timestamp, GMT offset |
| `0x06` | ESAProtocolVersion | ✅ answers | major/minor |
| `0x07` | ESALUNInfo2 (v2) | ⛔ **hangs forever** | request times out (client 5 s timeout) |
| `0x08` | ESAFirmwareInfo | ✅ answers | 2.0.1 build fields |
| `0x09` | ESAStatusInfo | ✅ answers | overall status/relayout |
| `0x0a` | ESASetCHAP | not probed | write-only page (MODE SELECT) |
| `0x0b` | ESASetSingleInitiator | ⛔ **hangs forever** | request times out |
| `0x0c` | ESASetUsedCapacity | not probed | write-only page |
| `0x0d` | ESASetLUNName | not probed | write-only page |
| `0x10` | SnapshotInfo | not probed | |
| `0x11` | DiskPackInfo | not probed | |
| `0x12` | DeviceInquiry / Admin | ✅ answers | |
| `0x14` | ISCSIAdminAlt | not probed | |
| `0x15` | LUNMappingInfo | not probed | used by the (unverified) write path |
| `0x30` | ESAOptions | ✅ answers | |
| `0x31` | ESAOptions2 | ✅ answers | port MTUs, IPs |
| `0x32` | NetworkInterfaces | ✅ answers | |
| `0x33` | SystemInfo | not probed | |
| `0x34` | SystemPerformance | not probed | |
| `0x35` | SlotInfo2 | ✅ answers | per-bay detail (temp, S.M.A.R.T.-ish) |
| `0x36`–`0x3a` | power/fan/controller/expander/battery | not probed | |
| `0x80` | EventLog / serial | ✅ answers | VPD `0x80` serial `DRA184801C00172` |
| `0x82` | KernelInterface | not probed | |

**Rule of thumb for this generation:** only the v1 LUN page (`0x04`) is
implemented; the v2 LUN page (`0x07`) and the single-initiator page (`0x0b`)
**never respond** and must never be requested without a hard timeout.

## 3. Verified page shapes

### 3.1 LUN v1 page (`0x04`) — 157 bytes

```
offset  size  field
0x00    1     0x7a  (page code, & 0x3F == 0x3A)
0x01    1     0x04  (sub-page)
0x02    2     BE16 additional length (153 = 0x99, i.e. pageLen - 4)
0x04    1     declared slot count  -> 0x0b (11)   <-- exceeds physical records!
0x05    8*19  8 records @ stride 0x13
```

Each 0x13-byte record:

```
+0   1   0x11
+1   1   0x00
+2   1   LUN id
+3   8   BE64 max capacity (LUN 0: 71.6 TB decimal)
+0xb 8   BE64 used capacity (~30 TB on LUN 0)
```

**Parser contract (regression-pinned in
`DroboKitTests/LiveFirmwareConformanceTests.swift`):**

- clamp the declared count to the records physically present
  (`min(declared, (len - 5) / 0x13)`), and
- drop all-zero (unprovisioned) records instead of throwing.

### 3.2 Serial / firmware

- VPD page `0x80`: `DRA184801C00172`
- `0x08` firmware info: 2.0.1

## 4. Write path status

`addVolume` / `deleteVolume` now MODE SELECT **sub-page `0x04`** (v1 record
layout: `[0x11, 0x00, lunID, be64 maxCap, be64 usedCap]`), matching the page
this generation serves. The CDB for a 1-record add is byte-exact:

```
55 01 3a 04 00 00 00 00 18 00
```

> **Unverified against live firmware** — no writes have been issued. The
> read-only safe-mode gate remains the default; writes require an explicit
> unlock.
 > **Capacity writes are a proven no-op:** `lun_sizing_and_resize.md` shows
 > (firmware 2.0.1 call-graph) that the per-LUN max-capacity array
 > (`max_lba_per_lun`) has no host-reachable writer — a `0x04` write carrying
 > a new `maxCap` for an *existing* LUN is accepted but ignored. Per-LUN
 > sizing is create (`0x12`) / delete (`0x13`) only.

## 5. UDP 5002 discovery

- **Probe (verified layout, 306 bytes / 0x132):** `DRINETTM` magic, local IPv4
  BE32 at `0x08`, flag `0x0001` at `0x0c`, `0x36` at `0x0e`, service ID
  `DroboControl-macOS` at `0x12`, initiator name at `0x32`, zero tail.
  Pinned in `DroboKitTests/DiscoveryConformanceTests.swift`.
- **Response (NOT yet verified against live firmware):** parsed as a 16-byte
  `DRINETTM` header (`[8]` opcode, `[9]` flag, BE32 length at `[12..15]`) +
  payload, per `tm_socket_protocol_ref.md` §4. Every responder's raw hex is
  retained (`DiscoveryHit.rawHex`).

**To pin the response byte-for-byte:** run `droboctl discover --hex` with a
B810i on the LAN, then add the captured hex as a conformance test.

## 6. Client safety model

- **Read-Only Safe Mode is ON by default** on the live transport; every
  `dataOut` (MODE SELECT / `0xea`) is rejected in software until explicitly
  unlocked for the session.
- The two hanging sub-pages (`0x07`, `0x0b`) are gated: `0x0b` overlay fetch
  is off by default (`DroboClient.fetchSingleInitiatorOverlay = false`), and
  the LUN read/write path uses `0x04`.
