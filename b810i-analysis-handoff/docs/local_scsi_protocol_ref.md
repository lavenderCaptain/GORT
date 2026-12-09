# Drobo Local / Thunderbolt Direct-Attach Management Plane — Protocol Contract

> Reverse-engineered from `TrustedDataSCSIDriver.arm64e` (v1.9.1).
> This is the **direct-attach** (local Thunderbolt/SAS, no ATTO XtendSAN, no iSCSI)
> management path. It is a *separate* plane from the networked iSCSI protocol in
> `iscsi_protocol_ref.md`.
>
> Source of truth: `analysis/kext_decompiled/*.c` (Ghidra 11.4.3, x86_64 slice — identical
> logic to arm64e, no PAC noise) + raw `.data` dump of the `sMethods` table at vaddr `0xb950`,
> cross-checked against the full userspace protocol implementation in `analysis/decompiled/*.c`
> (523 functions of `DDService64d`, x86_64, Ghidra 11.4.3). Where the two disagree, the
> wire-level parsers of `DDService64d` are authoritative (they validate what the firmware sends).

---

## 1. Architecture verdict (what the kext actually is)

`TrustedDataSCSIDriver.kext` is a **thin SCSI command router**, not a block/RAID driver.

- Driver class `com_TrustedData_driver_VendorSpecificType00` **extends the standard
  `IOSCSIPeripheralDeviceType00`** (SCSI SBC / direct-access, peripheral type `0x00`).
  The **data block-I/O path is inherited from Apple's base class** — the kext adds no
  proprietary read/write path.
- The kext adds exactly one thing the base class does not provide for a userspace client:
  an **`IOUserClient`** (`com_TrustedData_UserClient_SCSIType00`) that exposes a small
  set of **raw management CDBs** the standard stack does not surface to userspace:
  - MODE SENSE / MODE SELECT against vendor mode pages,
  - the `0xea` vendor-specific command,
  - ATA pass-through (`0x28`/`0x3c`).
- Every one of those is implemented by building a **standard SCSI CDB** and calling the
  base-class transport `IOSCSIPrimaryCommandsDevice::SendCommand` → `GetAutoSenseData`.
  **No proprietary framing, no cipher on this path** (the `simpleEncryptDecryptData` cipher
  from the iSCSI plane is *not* used here).

Consequence: the management plane is **pure SCSI CDB injection over a local link**, gated
only by an `IOUserClient` door. That is what a userspace replacement must either reuse or
re-provide.

The two kexts, both universal (`x86_64` + `arm64e`):
| kext | role |
|---|---|
| `DroboTBT.kext` | lower-level Thunderbolt PCI **SCSI task-port / controller** driver |
| `TrustedDataSCSIDriver.kext` | the **peripheral (LUN) driver + IOUserClient** = the management door |

For userspace replication only the latter's method table matters, and it is thin.

---

## 2. The `IOUserClient` selector table (byte-exact)

Class `com_TrustedData_UserClient_SCSIType00` (extends `IOUserClient`).
Dispatcher: `externalMethod(selector, args, dispatch, target, ref)` @ `0x3740`.
Bounds: `selector < 0xb` (11 selectors). Table `sMethods` @ vaddr `0xb950` (11 × 24 bytes).

Each 24-byte entry:
```
+0x00  function   ptr   static handler  (takes target, void*, IOExternalMethodArguments*)
+0x08  inCount    u32   number of in-arguments (structs + scalars)
+0x10  inStruct   u32   byte size of the single in-struct (0 if none)
+0x14  outCount   u32   number of out-arguments (structs + scalars)
+0x18  outStruct  u32   byte size of the single out-struct (0 if none)
```

| idx | function   | name                            | inCount | inStruct | outCount | outStruct | target |
|----:|-----------:|---------------------------------|--------:|---------:|---------:|----------:|--------|
|  0  | `0x37f0`   | `sOpen`                         |   0     |    0     |    0     |    0      | client |
|  1  | `0x37fe`   | `sClose`                        |   0     |    0     |    0     |    0      | client |
|  2  | `0x380c`   | `sGetESAModePage`               |   2     |    0     |    1     |  **0x51c** | **driver** |
|  3  | `0x383e`   | `sSetESAModePage`               |   3     | **0x51c**|    0     |    0      | **driver** |
|  4  | `0x3860`   | `sVendorSpecificOut`            |   0     |  0x18    |    0     |    0      | client |
|  5  | `0x386e`   | `sVendorSpecificIn`             |   0     |  0x18    |    0     |  0x04     | client |
|  6  | `0x3894`   | `sVendorSpecificPassThroughOut` |   0     |  0x20    |    0     |    0      | client |
|  7  | `0x38a2`   | `sVendorSpecificPassThroughIn`  |   0     |  0x20    |    0     |  0x04     | client |
|  8  | `0x38c8`   | `sSetLoggingLevel`              |   1     |    0     |    0     |    0      | client |
|  9  | `0x38f6`   | `sataReadCommandMethod`         |   0     |  0x28    |    0     |  0x10     | client |
| 10  | `0x391c`   | `sataWriteCommandMethod`        |   0     |  0x28    |    0     |  0x10     | client |

### Routing rule
`externalMethod` defaults `target = client`. It then sets `target = *(this+0xd8)` (the
**driver** object) iff bit `selector` of `0x7f3` is **clear**:
```
0x7f3 = 0b011111110011   →  only bits 2 and 3 are clear in [0..10]
```
⇒ **selectors 2 & 3 (`Get`/`Set`ESA mode page) run against the driver object; all other
selectors run against the user-client** (which then fetches the driver at `this+0xd8` and
calls the driver method internally). This matches the handler signatures exactly:
`sGetESAModePage(driver*, …)` vs `sVendorSpecificIn(client*, …)`.

### Driver object binding
- `initWithTask` zeroes `this+0xd8` (provider), stores `this+0xe0 = owningTask`.
- `start(provider)`: `this+0xd8 = safeMetaCast(provider, com_TrustedData_driver_VendorSpecificType00::metaClass)`.
- `open()`: requires `this+0xd8 != NULL`, then calls `provider->open(this, 0, 0)`
  (driver vtable `+0x5d0`). Errors `0xe00002d9` (no provider) / `0xe00002c5` (open failed).

---

## 3. Per-selector argument contracts

Scalar sizes are u32. "struct" sizes as in the table above.

### sel 0/1 — lifecycle
`open()` / `close()`. No arguments. (close: `sClose` → `this->vtable[0x968]`.)

### sel 2 — `GetESAModePage(pageNum, pageSize) → (pageBuffer, bytesReturned)`
- IN scalars (2): `pageNum` (u32), `pageSize` (u32).
- OUT: struct `_ESAModePageStruct` (0x51c) + scalar `bytesReturned` (u32).
- Driver `getESAModePage(pageNum, pageSize, _ESAModePageStruct*, u32* bytesReturned)`.

### sel 3 — `SetESAModePage(pageNum, size, pageBuffer) → ()`
- IN: struct `_ESAModePageStruct` (0x51c) + scalars `pageNum` (u32), `size` (u32).
- OUT: none.
- Driver `setESAModePage(pageNum, size, const _ESAModePageStruct*, u32)`.

### sel 4 — `VendorSpecificOut(ESAVendorSpecificStruct) → ()`
Send a `0xea` vendor command, no return data. IN struct `ESAVendorSpecificStruct` (0x18).

### sel 5 — `VendorSpecificIn(ESAVendorSpecificStruct) → ESAVendorResponseStruct`
Send a `0xea` vendor command, read a **4-byte** response (`ESAVendorResponseStruct`, 0x04).

### sel 6 — `VendorSpecificPassThroughOut(ESAVendorSpecificCDBStruct) → ()`
Send a **raw client-supplied CDB** (up to 0x8000-byte data out), no return.
IN struct `ESAVendorSpecificCDBStruct` (0x20).

### sel 7 — `VendorSpecificPassThroughIn(ESAVendorSpecificCDBStruct) → ESAVendorResponseStruct`
Send a raw CDB, read a **4-byte** response.

### sel 8 — `SetLoggingLevel(u32)`
IN scalar 1: log level. Drives `_gLogLevel` (kext-side).

### sel 9/10 — `ataReadCommandMethod` / `ataWriteCommandMethod`
IN struct `ATACmdMethodRequestStruct` (0x28); OUT `ATACmdMethodResponseStruct` (0x10).

---

## 4. Struct layouts (byte-exact, as consumed by the handlers)

### `_ESAModePageStruct` — 0x51c (1308) bytes
Envelope + page-data region. Observed access in the drivers:
- `+0x04` … page payload (page-specific fields, big-endian).
- The per-page payload starts at the page-specific offset; `bytesReturned` is returned
  out-of-band (sel 2) rather than stored inside the struct.
- Buffer is a fixed 0x51c staging area; the largest single page is `0x31` (0x200 = 512 B).

### `ESAVendorSpecificStruct` — 0x18 (24) bytes
`+0x00` TransId (u8, logged as `param[2]`), `+0x08` bufferSize (u32, max `0x8000`),
`+0x10` buffer pointer, then 6 CDB-ish fields (the `0xea` op fields).

### `ESAVendorSpecificCDBStruct` — 0x20 (32) bytes
Raw-CDB pass-through: `+0x14` bufferSize (u32, max `0x8000`), `+0x18` buffer pointer,
plus the CDB opcode + 8 CDB bytes + length (validated against the pass-through allow-list,
see §5.4).

### `ESAVendorResponseStruct` — 0x04 (4) bytes
`+0x00` bytesReturned (u32).

### `ATACmdMethodRequestStruct` — 0x28 (40) bytes
```
+0x00  u32  cmd / LUN        (ATA command code; e.g. READ(10) → builds 0x28 CDB)
+0x08  ptr  writeBuffer
+0x10  u32  writeSize        (must be < 0x10001; validated in ataReadCommandMethod)
+0x14  u32  LBA / id
+0x18  ptr  readBuffer
+0x20  u32  readSize
```

### `ATACmdMethodResponseStruct` — 0x10 (16) bytes
```
+0x08  u32  status           (set to 1 on entry, updated on completion)
+0x0c  u32  bytesTransferred
```

---

## 5. Mode-page catalog (authoritative — kext `getESAModePage` × DDService64d `ESAProtocol` cross-check)

### 5.0 Wire model (both sides agree)

Every ESA mode page is a payload under the **vendor super-page `0x7a`**:

```
[0] = 0x7a            super-page code (validated by every parse, error "wrong page code")
[1] = sub_page        sub-page discriminator (== the kext's `pageNum`)
[2..3] = BE16 size    (page-specific, e.g. total or payload length)
[4]  = enabled/0x01   or count (list pages)
[5:] = payload
```

The kext user-API `pageNum` (sel 2/3) **is** the sub-page byte: the kext catalog and the
DDService64d `getSubPageType()` values are identical (verified: `1,2,3,4,5,6,7,8,9,0x10,0x11,
0x12,0x15,0x30..0x3a,0x80,0x82` line up one-for-one). MODE SENSE(10) `0x5a` requests
super-page `0x7a` (sub-page select `b1=0x08`); the firmware returns the sub-page payload.

### 5.1 Complete sub-page table

Sizes are `calculateModePageSize()` (fixed pages) or list geometry (list pages).
"set" pages are write-only (MODE SELECT); "n/a in kext 1.9.1" = present in DDService64d
but not exposed by the v1.9.1 kext catalog.

| sub-page | class (DDService64d)            | size / geometry                          | kind  |
|---------:|---------------------------------|------------------------------------------|-------|
| `0x01`   | ESAConfigurationInfo            | 0x1c                                     | get   |
| `0x02`   | ESACapacityInfo / …InfoPT      | 0x24 / 0x48                              | get   |
| `0x03`   | ESASlotInfo                     | hdr 5 (count@[4]) + N × struct(0x58), per-record size from `calculateModePageSize` | list/get |
| `0x04`   | ESALUNInfo                      | hdr 5 (count@[4]) + N × **0x13** records | list/get |
| `0x05`   | ESASystemSettings               | 0x2a                                     | get/set |
| `0x06`   | ESAProtocolVersion              | 6                                        | get   |
| `0x07`   | ESALUNInfo2                     | hdr 5 (count@[4]) + N × **0x13** records (struct 0x28) | list/get, **not in kext 1.9.1** (→ `0xe00002c2`) |
| `0x08`   | ESAFirmwareInfo                 | 0x13a (build number @+0xc)               | get   |
| `0x09`   | ESAStatusInfo                   | 0xc (status @+0x18, relayout_count @+8 in struct) | get |
| `0x0a`   | ESASetCHAP                      | 0x20; secret 0x11 B @+6, XOR-encrypted   | **set** |
| `0x0b`   | ESASetSingleInitiator           | —                                        | **set** |
| `0x0c`   | ESASetUsedCapacity              | —                                        | **set** |
| `0x0d`   | ESASetLUNName                   | generate requires ≥ 0x87                 | **set** |
| `0x10`   | ESASnapshotInfo                 | hdr 4 (count @+2 BE16) + N × **0x14** (struct 0x18) | list/get, not in kext 1.9.1 |
| `0x11`   | ESADiskPackInfo                 | 0x2b1                                    | get   |
| `0x12`   | ESADeviceInquiry                | 0xc0 (VPD path)                          | get, not in kext 1.9.1 |
| `0x15`   | ESALUNMappingInfo               | 0x21 (lunid @+5, BE16 idx @+6, 25-B name @+8) | get/set |
| `0x30`   | ESAOptions                      | 0xd (yellow threshold)                   | get/set |
| `0x31`   | ESAOptions2                     | 0x200 (8 × u64 flags @+0x10..0x17)       | get/set |
| `0x32`   | ESAModePageB1200NetworkInterfaces | 0x148                                  | get   |
| `0x33`   | ESASystemInfo                   | 0x18 (u32 @param[8], u8 array @param[c]) | get   |
| `0x34`   | ESASystemPerformance            | 0x20                                     | get   |
| `0x35`   | ESASlotInfo2                    | hdr 0xc (count @+8) + N × variable (struct 0x78) | list/get |
| `0x36`   | ESAPowerSupply                  | 0x2d                                     | get   |
| `0x37`   | ESAFanInfo                      | 0x2e                                     | get   |
| `0x38`   | ESAControllerCard               | 0x55 (3 × 16-B strings @+0x11/+0x2a/+0x31) | get |
| `0x39`   | ESAExpanderInfo                 | 0x2d                                     | get   |
| `0x3a`   | ESABatteryInfo                  | 0x2d                                     | get   |
| `0x80`   | ESAEventMessages **and** ESADeviceSerial | event log: hdr 6, count BE16 @+2, recs @6 (len-prefixed, type `1`=state change 0x10 B); **or** VPD serial page 0x1c | get, not in kext 1.9.1 |
| `0x82`   | ESAGetKernelInterfaceInfo       | —                                        | get, not in kext 1.9.1 |
| runtime  | ESAiSCSIAdmin                   | 0x208; sub-page = `this[0xac]` (set at construction); 2 × 0x51-B XOR fields @+5/@+0x56 | get/set, not in kext 1.9.1 |

Version note: `getMaximumModePageSize(version)` dispatches on the protocol-version
page (6-byte page: major @param[4], minor @param[5]) — page sizes can differ per
firmware generation; the constants above are the DDService64d (v1.9.x) values.

This maps directly to the user-facing surface:
- LUN management → `0x04` / `0x07`, name via `0x0d`, mapping `0x15`
- status → `0x09`, `0x02`
- health → `0x03`/`0x35` (slots), `0x01` (config), `0x36..0x3a` (PSU/fan/CC/expander/battery)
- feature/option state → `0x30`/`0x31`
- identity/serial → `0x12` (VPD inquiry), `0x80` (VPD serial, 0x1c)
- iSCSI admin → runtime sub-page (0x208), CHAP `0x0a`

### 5.2 ESA system-operation opcodes (`0xea` vendor CDB, DDService64d call sites)

| opcode | name (from trace strings / call site)              | call site |
|-------:|----------------------------------------------------|-----------|
| `0x0d` | ESA_SYSOPID_STANDBY_ESA                            | `ESAMPDevice::shutdownESA` → `execCmd(sess,0xd,1,0,0)` |
| `0x17` | ESA_SYSOPID_POWER_OFF_ESA                          | `ESAMPDevice::shutdownESA` → `execCmd(sess,0x17,1,0,0)` |
| `0x20` | ESA_SYSOPID_GET_NEXT_UNIQUE_LUNID                  | `ESASCSISession::GetNextUniqueLUNID` → `sendSystemOperation(this,0x20,…)` |
| `0x22` | user event log (read reqType=0, write reqType=2)   | `ESASCSISession::getUserEventLog` / `postUserEvent` → `ESASystemOperationRequest(…,0x22,…, 0x8000, …)` |
| `0x84` | LUN initiator extra info (len 0x7c00)              | `ESASCSISession::getLunInitiatorExtraInfo` → `sendSystemOperation(this,0x84,…,0x7c00,…)` |

CDB shape (10-byte, from `ESASystemOperationRequest` ctor @ 0x1000c56e4):
`[0]=0xea [1]=0x10 [2]=(reqType==0)<<7 [3]=opcode [4]=seq [5]=0 [6]=0x21 [7..8]=BE16 len [9]=0` —
byte-exact implementation in `esacipher.py::esa_sysop_cdb`.

---

## 6. CDB encodings (as built by the `CREATE_*_CDB` helpers)

All go through `IOSCSIPrimaryCommandsDevice::SetCommandDescriptorBlock(…)` then
`SetDataTransferDirection` / `SetDataBuffer` / `SetRequestedDataTransferCount` /
`SetTimeoutDuration`, then `SendCommand` → `GetAutoSenseData`.
`SetCommandDescriptorBlock(target, cdbLen, b0, b1, b2, b3, b4, b5, b6, b7, b8, b9)` =
a 10-byte CDB.

### 6.1 MODE SENSE(10) — opcode `0x5a`  (driver `GetModePage` → `CREATE_CDB`)
Direction device→host (`IOMemoryDescriptor::withAddress(buf, len, 1)`).
`b0=0x5a`, `b1 = param6<<3 | param5<<4` (page control / sub-page select),
`b2 = param7<<6 | param8`, `b3 = param9`, `b7 = len>>8`, `b8 = len` (allocation length).
`GetModePage(pageNum, buf, &len)` issues it with the page code + allocation length.

### 6.2 MODE SELECT(10) — opcode `0x55`  (driver `SetModePage` → `CREATE_CDB`)
Direction host→device (`withAddress(buf, len, 2)`). Same shape as 6.1.
`SetModePage(pageNum, buf, len)` issues it.

### 6.3 VENDOR `0xea` — (driver `vendorSpecificIn/Out` → `CREATE_VSP_CDB`)
`b0=0xea`, `b1 = param4`, `b2 = (param3==0x02)<<7` (direction/select bit),
`b3 = param5` (sub-page code), `b4=0`, `b5=param6`,
`b6 = param8<<5 | param7<<6 | param9` (operation field), `b7=len>>8`, `b8=len`.
The `param3==0x02` bit distinguishes In vs Out.

### 6.4 ATA pass-through — (driver `ataReadData` → `CREATE_CDB`)
`ataReadData(lba, md, sectors, ATACmdMethodResponseStruct*)` builds the SCSI
ATA PASS-THROUGH (12) READ — CDB `28 00 <LBA BE32> 00 <sect BE16> 00` — transfers
`sectors*512` bytes, returns `bytesTransferred` at `+0xc`.
(Write is the `0x3c` counterpart.)

### 6.5 Raw-CDB pass-through — (driver `vendorSpecificPassThroughIn/Out` → `CREATE_PASS_THROUGH_CDB`)
`b0..b9` are copied verbatim from the client-supplied CDB (`param_4[0..8]`).
Allowed opcodes (allow-list in the validation mask):
- a band around `0x00..0x1f` (region `byte+0x16 < 0x3f`, bit-mask `0x4000010000000001`), and
- a band `0x2a..0x3a` (region `byte-0x2a < 0x31`, bit-mask `0x1080000000001`) → e.g.
  `0x28` (ATA READ), `0x3c` (ATA WRITE), plus the `0x30`/`0x3a` control opcodes.
Anything else → `CREATE_PASS_THROUGH_CDB unpermitted CDB opcode`.

---

## 7. Error code map

| IOReturn | decimal | meaning (kext log) |
|----------|---------|--------------------|
| `0xe00002c2` | (−0x1FFFFD3E) | **Bad argument** — unsupported mode page (incl. `0x07`) |
| `0xe00002c5` | — | client `open()` — provider->open failed |
| `0xe00002bc` | — | `kIOReturnUnexpectedSenseLength` — from `GetAutoSenseData` |
| `0xe00002cd` | — | **not open** — get/set/vendor/ATA called before `open()` |
| `0xe00002d9` | — | client `open()` — no provider (`fProvider` NULL) |
| `0xe00002e9` | — | **operation failed** — MODE SENSE/SELECT / page op returned non-OK |
| `0xe0000010` | — | `kIOMessageServiceIsTerminated` (user-client `message`) |

---

## 8. Userspace integration contract (how a client drives it)

The door is a standard `IOKit` `IOUserClient`. A userspace client:
1. `IOServiceMatching("com_TrustedData_UserClient_SCSIType00")` (or the driver
   `com_TrustedData_driver_VendorSpecificType00`), get the registered service.
2. `IOServiceOpen` → obtain a connection.
3. `IOConnectCallStructMethod(conn, selector, inStruct, inSize, outStruct, outSize, …)`
   with `selector` from §2, structs from §4.
4. `sel 2/3` read/write mode pages; `sel 5` issues `0xea` ops; `sel 7` raw CDBs;
   `sel 9/10` ATA.

This is **exactly** the surface the original `DDService64d` service used — the only
difference is that here the CDBs go over the **local TB/SAS link** (via `DroboTBT` +
the base SCSI task port) rather than over iSCSI.

---

## 9. "Can we drop the kext entirely?" — honest assessment

The management plane is raw-SCSI CDB injection to a **local** peripheral LUN. On stock
macOS the ways to inject arbitrary SCSI CDBs to a *local* drive are:
- a **kext** using `IOSCSIPeripheralDeviceType00` (what the vendor does), or
- an **`IOUserClient`** exposed by some loaded driver (vendor kext, or our own).

There is **no Linux-`SG_IO` / Solaris-`SCSI`-ioctl equivalent on stock macOS for local
block devices** — `/dev/rdiskN` only does block I/O, and there is no public userspace
"issue raw CDB to local LUN" API. So:

| Option | kext required? | notes |
|--------|----------------|-------|
| **A. Reuse vendor `IOUserClient`** | vendor kext present | works today; no kernel code *we* author; this is the `DDService64d` model |
| **B. DriverKit extension (ours)** | our signed DriverKit (runs out-of-kernel, sandboxed) | Apple-blessed modern replacement; a userspace client talks to our IOUserClient |
| **C. Zero kernel component** | — | **not feasible** on stock macOS for local raw-SCSI CDBs |

**Decision needed** before building the client: is the goal "no kernel code *we* write"
(→ Option A, build now) or "no vendor kext at all" (→ Option B, scaffold a DriverKit
peripheral driver that re-exposes this same 11-selector surface)?

---

## 10. Provenance

- Binary: `analysis/kext_bin/TrustedDataSCSIDriver.{arm64e,x86_64}` (carved from the fat
  kext; arm64e slice = cputype `0x0100000C` per `lipo`/`vtool`/`file`).
- Decompiled: `analysis/kext_decompiled/*.c` (101 functions, Ghidra 11.4.3 headless,
  0 failures).
- `sMethods` table: raw `.data` @ vaddr `0xb950`, x86_64 slice.
- Version string in logs: `V1.9.1`.
- Userspace protocol impl: `DDService64d` (Mach-O x86_64, 6.9 MB) →
  `analysis/decompiled/*.c` (523 functions, Ghidra 11.4.3).
- vtable mapping (class → getSubPageType/parse/generate/calculateModePageSize):
  `analysis/vt_dump.py` (mach-o load-command fileoff mapping; e.g.
  ESAiSCSIAdmin vtable @ 0x1004d1a20, +0x28 = calculateModePageSize, +0x30 = getMaximumModePageSize).
- Reference implementations (byte-exact, self-testing): `analysis/esacipher.py`
  (cipher + page codecs + CDB builders), `analysis/esatm_socket.py` (TM framing).
- ecmd vocabulary (TM command routing): `analysis/ecmd-enum-table.txt` (103 entries,
  `TMCmdNames` @ 0x10004cf6e0; `RouteCommand` dispatches cases 0x2a..0x66).
