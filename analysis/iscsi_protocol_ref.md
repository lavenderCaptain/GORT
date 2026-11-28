# Drobo / ATTO XtendSAN iSCSI Protocol Reference

Reverse-engineered protocol reference for the iSCSI control and data plane used by
**DDService64d** (Drobo / ATTO XtendSAN macOS service). Every claim below is
grounded in Ghidra 11.4.3 (native `mac_arm_64`) decompilation; each section cites
the exact decompiled artifact in `analysis/decompiled/` and the symbol it came from.
Nothing is guessed — where the decompilation is ambiguous, that is stated explicitly.

This document is a *protocol* reference (byte layouts, opcodes, flows), not a
source dump. For the machine-checked reference implementation and self-tests, see
`analysis/esacipher.py` (all self-tests pass).

---

## 1. Scope and artifact index

**Target.** x86_64 Mach-O `DDService64d`. Decompile corpus: 518 functions
(`analysis/decompiled/*.c`), built over three passes (method-name filter →
address-mapped entry points → explicit transport/CDB/protocol-primitive re-run).

| Artifact | What it is | Count |
|---|---|---|
| `analysis/decompiled/*.c` | Ghidra decompiled C, one file per function, header line `// <name> @ 0x<addr>` | 518 |
| `analysis/iscsi-symbols.txt` | `nm`/`c++filt` iSCSI/LUN/CHAP/discovery/admin symbols | 1,121 |
| `analysis/ecmd-vocabulary.txt` | `eCmd*` control-token vocabulary | 106 |
| `analysis/esa_addr.txt` | Address list fed to the address-mapped decompile pass | 228 |
| `analysis/esa_addr_names.txt` | Address → demangled-name resolution log | — |
| `analysis/esacipher.py` | Reference implementation + self-tests (cipher, page codecs, CDB builders) | — |

**Decompile ground rules.** Decompile functions are named by the demangled symbol;
where two overloads share a name the file suffix is the entry address
(e.g. `ESASystemOperationRequest_1000c56e4.c`). Address → function is recoverable
from the `// <name> @ 0x<addr>` header on every file.

**Two planes, two transports.**
- **Control plane** — SCSI **MODE SELECT / MODE SENSE** carrying "mode pages"
  (the `0x7a`-headed records below). Used for admin identity, CHAP, LUN mapping,
  info, and configuration.
- **Data/admin-op plane** — a vendor-specific `0xea` CDB ("ESA system operation")
  carrying `ESA_SYSOPID_*` operations (LUN info, user events, standby, power-off).
- **Out-of-band shell plane** — the ATTO `xtendsancli` binary for
  target **discovery / login / logout** (the actual iSCSI session setup is done
  by a helper binary, not by DDService64d's own iSCSI stack).

---

## 2. The cipher: `simpleEncryptDecryptData`

**Function:** `simpleEncryptDecryptData(char *data, int len)` @ `0x10004b3da`
(artifact: the `*.c` in `analysis/decompiled/`; cited by `esacipher.py`).

Decompiled semantics (verbatim, all bytes):

```c
if (len > 0) {
    byte k = 0x74;
    do {
        k = k * 13 + 0x5f;      // k(n+1) = (k(n)*13 + 0x5f) & 0xFF
        *data++ ^= k;
    } while (--len);
}
```

- **Symmetric XOR.** The same call encrypts and decrypts (XOR is its own inverse;
  the keystream is stateless, seeded by the constant `0x74` on every call).
- **Keystream** is a byte LCG: seed `k0 = 0x74`, `k(n+1) = (k(n)*13 + 0x5f) & 0xFF`.
  The first three keystream bytes are `0x43, 0xC6, 0x6D` (the seed `0x74` is never
  emitted; the LCG advances *before* each XOR). Worked: `0x74*13+0x5f = 0x643 → 0x43`;
  `0x43*13+0x5f = 0x3C6 → 0xC6`; `0xC6*13+0x5f = 0xA6D → 0x6D`.
- **No secret key.** The "encryption" is purely obfuscation against casual
  `strings` inspection of mode pages on the wire / in config; it is trivially and
  intentionally reversible. Treat it as an encoding, not protection.

**Worked example** (from `esacipher.py`, self-test passes):

```
plain = b"iq.20100-001"
enc   = b"*\xb7C\xda\x17k\xc1\xacf\x1e\x85\xa1"
esa_xor(enc) == plain        # round-trip holds
```

**Where it is applied.** Every identity/credential string inside a mode page
(admin initiator/target names, CHAP secret, LUN names where applicable) is passed
through this XOR before `MODE SELECT` and reversed after `MODE SENSE`. The exact
page/offset applications are in §4.

Reference implementation: `esacipher.esa_xor()` — `k = 0x74; k = (k*13+0x5f)&0xFF; out ^= k`.

---

## 3. Mode-page envelope

Every mode page — whether read (`MODE SENSE`, opcode `0x5a`) or written
(`MODE SELECT`, opcode `0x55`) — is a `0x7a`-headed record. The envelope is
uniform across all 33 page classes; per-page classes differ only in the payload
after byte 5 and in the size written to `[2..3]`.

**Envelope** (byte indices; "size" = the page's total length in bytes):

| Byte | Value | Meaning |
|---|---|---|
| `[0]` | `0x7a` (`'z'`) | page code — constant, all pages |
| `[1]` | `sub_page` | the sub-page code from the catalog below |
| `[2]` | `size >> 8` | total page length, **big-endian** high byte |
| `[3]` | `size & 0xff` | total page length, **big-endian** low byte |
| `[4]` | `0x01` | enabled / present flag (set on every generated page) |
| `[5..]` | payload | page-class-specific (see §4) |

The big-endian size write is confirmed in every `generate`:
`*(ushort*)(param_2+2) = uVar2 << 8 | uVar2 >> 8` (e.g. `generate_1000a12d6.c:31`).
Note `uVar2` is the *payload* length; the size written to `[2..3]` is that value
(the page code+subpage+size+enabled header is not counted into it, and the value
matches `calculateModePageSize` for each class).

### 3.1 Page catalog (authoritative)

Derived by cross-joining each class's `getSubPageType()` (sub-page code),
`calculateModePageSize()` (size), and `generate()` (read-only classes emit
"Not supported"). 33 classes, **2 read-only** (`ESADeviceInquiry`,
`ESADeviceSerial`). Variable sizes (`sVar6`, `uVar1`, `cVar6`, the `* 2 | 6`
expressions) are record-count/length dependent — they scale with the number of
records carried, as detailed in §4.

| Sub-page | Class | Size | Access |
|---|---|---|---|
| `0x01` | `ESAConfigurationInfo` | `0x1c` | R/W |
| `0x02` | `ESACapacityInfo` | `0x24` | R/W |
| `0x02` | `ESACapacityInfoPT` | `0x48` | R/W |
| `0x03` | `ESASlotInfo` | record-count × (var) | R/W |
| `0x04` | `ESALUNInfo` | `N × 0x13 + hdr` | R/W |
| `0x05` | `ESASystemSettings` | `0x2a` | R/W |
| `0x06` | `ESAProtocolVersion` | `6` | R/W |
| `0x07` | `ESALUNInfo2` | `N × 0x13 + hdr` | R/W |
| `0x08` | `ESAFirmwareInfo` | `0x13a` | R/W |
| `0x09` | `ESAStatusInfo` | var | R/W |
| `0x0a` | `ESASetCHAP` | `0x20` | R/W |
| `0x0b` | `ESASetSingleInitiator` | `0x10` | R/W |
| `0x0c` | `ESASetUsedCapacity` | var | R/W |
| `0x0d` | `ESASetLUNName` | `0x87` | R/W |
| `0x10` | `ESASnapshotInfo` | var | R/W |
| `0x11` | `ESADiskPackInfo` | `0x2b1` | R/W |
| `0x12` | `ESADeviceInquiry` | `0xc0` | **READ-ONLY** |
| `0x15` | `ESALUNMappingInfo` | `0x21` | R/W |
| `0x30` | `ESAOptions` | `0xd` | R/W |
| `0x31` | `ESAOptions2` | `0x200` | R/W |
| `0x32` | `ESAModePageB1200NetworkInterfaces` | `0x148` | R/W |
| `0x33` | `ESASystemInfo` | `0x18` | R/W |
| `0x34` | `ESASystemPerformance` | `0x20` | R/W |
| `0x35` | `ESASlotInfo2` | record-count × (var) | R/W |
| `0x36` | `ESAPowerSupply` | `0x2d` | R/W |
| `0x37` | `ESAFanInfo` | `0x2e` | R/W |
| `0x38` | `ESAControllerCard` | `0x55` | R/W |
| `0x39` | `ESAExpanderInfo` | `0x2d` | R/W |
| `0x3a` | `ESABatteryInfo` | `0x2d` | R/W |
| `0x80` | `ESADeviceSerial` | `0x1c` | **READ-ONLY** |
| `0x80` | `ESAEventMessages` | var | R/W |
| `0x82` | `ESAGetKernelInterfaceInfo` | `0x14b` | R/W |
| — | `ESAiSCSIAdmin` | `0x208` | R/W (sub-page `0x12` **or** `0x14`, state-selected) |

**Sub-page collisions.** Two sub-page codes are shared by two classes:
- `0x12`: `ESADeviceInquiry` (read-only) **and** `ESAiSCSIAdmin` (admin identity).
- `0x80`: `ESADeviceSerial` (read-only) **and** `ESAEventMessages`.

The admin page's sub-page is *not* a constant: `ESAiSCSIAdmin::getSubPageType()`
@ `0x1000a13b2` returns `this[0xac]` (an instance field), and its `generate`
@ `0x1000a12d6` writes `[1] = 0x12` or `[1] = 0x14` depending on a version/state
field. The `0x12`/`0x14` admin code therefore collides with `ESADeviceInquiry`
by code alone; they are distinguished by the rest of the page (admin carries the
two XOR-obfuscated `0x51`-byte identity strings, §4.1). This is a protocol
quirk, not an error in the catalog.

Reference: `esacipher.mp_header(sub_page, size, enabled)` → `[0x7a, sub_page, hi, lo, enabled]`.

---

## 4. Key page payloads (byte-exact)

Byte indices are absolute within the page (i.e. `[0]` is the `0x7a` page code).
XOR = the §2 cipher over the exact byte range named. Offsets are from the
decompiled `generate`/`parse` of each class; reference codecs in `esacipher.py`.

### 4.1 `ESAiSCSIAdmin` — sub-page `0x12`/`0x14`, size `0x208`
`generate` @ `0x1000a12d6` (`generate_1000a12d6.c`), `parse` @ `0x1000a1246`.

| Byte | Value | Meaning |
|---|---|---|
| `[0]` | `0x7a` | page code |
| `[1]` | `0x12` or `0x14` | sub-page (state-selected) |
| `[2..3]` | `0x0208` BE | size (`calculateModePageSize` @ `0x1000a13c0`) |
| `[4]` | `0x01` | enabled |
| `[5 .. 0x55]` | **0x51-byte field A**, XOR-obfuscated, NUL at `[0x55]` | identity string A (→ struct `this+0x0a`) |
| `[0x56 .. 0xa6]` | **0x51-byte field B**, XOR-obfuscated, NUL at `[0xa6]` | identity string B (→ struct `this+0x5b`) |

Decompiled core (`generate_1000a12d6.c` lines 23–38): `*param_2='z'`; `[1]=0x12/0x14`;
`*(ushort*)(+2)=uVar2<<8|uVar2>>8`; `[4]='\x01'`; `strncpy(+5, this+10, 0x51)`,
`[0x55]='\0'`; `strncpy(+0x56, this+0x5b, 0x51)`, `[0xa6]='\0'`; then
`simpleEncryptDecryptData(+5, 0x51)` and `simpleEncryptDecryptData(+0x56, 0x51)`.
Minimum buffer checked: `param_3 < 0xa2` rejected.

Reference: `esacipher.admin_generate(name_a, name_b, sub_page)` / `admin_parse(page)`.

### 4.2 `ESASetCHAP` — sub-page `0x0a`, size `0x20`
`generate` @ `0x1000a166a`, `parse` @ `0x1000a1602`, size @ `0x1000a16e2`.

| Byte | Value | Meaning |
|---|---|---|
| `[0..3]` | `0x7a 0x0a 0x00 0x20` | envelope (size `0x20`) |
| `[4]` | `0x01` | enabled |
| `[5]` | flag | CHAP flag (struct `this+0x10`) |
| `[6 .. 0x16]` | **0x11-byte secret**, XOR-obfuscated | CHAP secret (NUL-padded to 0x11) |

Minimum buffer checked: `param_3 < 0x12`. Reference: `esacipher.chap_generate(secret, flag)` / `chap_parse(page)` → `(secret, flag)`.

### 4.3 `ESALUNMappingInfo` — sub-page `0x15`, size `0x21`
`generate` @ `0x1000a14fc`, `parse` @ `0x1000a1468` (validates `page[0]==0x7a && page[1]==0x15`), size @ `0x1000a156a`.

| Byte | Value | Meaning |
|---|---|---|
| `[0..3]` | `0x7a 0x15 0x00 0x21` | envelope (size `0x21`) |
| `[4]` | `0x01` | enabled |
| `[5]` | LUN id | struct `this+0x10` |
| `[6..7]` | **BE16** LUN index | struct `this+0x0c` |
| `[8 .. 0x20]` | **0x19-byte name** (25 bytes), NUL-padded | LUN/volume name |

Reference: `esacipher.lunmap_generate(lunid, index, name)` / `lunmap_parse(page)` → `(lunid, index, name)`.

### 4.4 `ESALUNInfo` / `ESALUNInfo2` — sub-pages `0x04` / `0x07`
`generate` @ `0x10009e72c` / `0x10009ee74`; each carries a **header + N records**,
N in `[4]`, records start at `[5]`. Each record is 19 (`0x13`) bytes, laid out by
`ESALUNInfoStruct` `generate` @ `0x10009dfd6` / `parse` @ `0x10009df6e`:

| Byte | Value | Meaning |
|---|---|---|
| `[0..1]` | `0x11 0x00` BE | record size minus 2 (`0x13 − 2 = 0x11`) |
| `[2]` | LUN id | |
| `[3 .. 0xa]` | **BE64** capacity | |
| `[0xb .. 0x12]` | **BE64** extra field | |

Page: `[4]=N`, `[5 + i*0x13 ..]` = record `i`. Size written to `[2..3]` =
`N*0x13 + 1` (BE16). Reference: `esacipher.lun_record(...)`,
`luninfo_generate(records, sub_page)`, `lut_parse(page)`.

> **Variable-size pages** (`ESASlotInfo`, `ESALUNInfo2`, `ESAStatusInfo`,
> `ESASetUsedCapacity`, `ESASnapshotInfo`, `ESASlotInfo2`, `ESAEventMessages`)
> follow the same "header + fixed-size record array" pattern; their
> `calculateModePageSize` returns a `record-count × stride` expression (e.g.
> `(*(int*)(p+0x18) - *(int*)(p+0x10)) * 2 | 6`). The exact record stride for
> each is in its own `generate`/`parse` under `analysis/decompiled/` — decode
> those on demand; the four classes above are the auth/identity/LUN-bearing
> pages that a replacement client actually writes.

---

## 5. CDB transport layer

All three CDB families are 10-byte CDBs emitted through a single shared helper.
The **LUN is NOT in the CDB** — it lives in the `SCSIRequest` struct; this is
non-standard (a real MODE SELECT-10 puts the 20-bit LUN in `CDB[1:9]`), and it is
the single most important wire detail to get right.

### 5.1 Shared emitter: `SCSIRequest::constructSCSIRequest` @ `0x1000c4f12`
(`constructSCSIRequest.c`)

Signature: `(SCSIRequest *this, uchar const *cdb10, int cdblen, REQUEST_TYPE type, void *data, size_t datalen, ulong lun)`.

What it stores in the `SCSIRequest` object (struct offsets):

| Struct offset | Field | Source |
|---|---|---|
| `+0x00` | vtable | class-specific (set before the call, e.g. `&PTR__ModeSelectSCSIRequest_1004f79c0`) |
| `+0x08` | `REQUEST_TYPE` (4 bytes) | arg `param_4` (`type`) |
| `+0x0c` | **10-byte CDB** | copied from `cdb10`, 10 bytes |
| `+0x18` | (4 bytes) | arg `param_2` (`cdblen`) |
| `+0x20` | data-buffer pointer (`calloc`) | `param_5`/`param_6` |
| `+0x28` | data-buffer size | `max(this+0x40, param_6)` |
| `+0x30` | 8 bytes | arg `param_7` |
| `+0x38` | "owns buffer" flag | `data != NULL` |
| `+0x40` | **LUN (ulong)** | `param_7`/`param_11` — the 20-bit LUN, kept out of the CDB |

`this+8 = 2` is set in each ctor before `constructSCSIRequest` (a fixed field,
likely a protocol/protocol-family constant).

### 5.2 MODE SELECT — opcode `0x55`
`ModeSelectSCSIRequest` ctor @ `0x1000c5500` (`ModeSelectSCSIRequest_1000c5500.c`).
Ctor params: `(bool PF, bool SP, int sel, int sub_page, ushort len, uchar *data, ulong LUN)`.

CDB byte map (stack slots `local_22`→`uStack_19`, copied by `constructSCSIRequest`):

| CDB | Value | Source |
|---|---|---|
| `[0]` | `0x55` | opcode (MODE SELECT) |
| `[1]` | `(PF<<4) | SP` | `param_1<<4 | param_2` |
| `[2]` | `sel` (mgmt selector, `0x3a` at the known call site) | `param_3` |
| `[3]` | sub-page | `param_4` |
| `[4..6]` | `0x00` | zeroed |
| `[7]` | `len >> 8` (high) | `param_5 >> 8` |
| `[8]` | `len & 0xff` (low) | `param_5` |
| `[9]` | `0x00` | zeroed |
| — (struct `+0x40`) | LUN | `param_7` — **not** in CDB |

**Example** (admin page, sub `0x12`, size `0x208`, PF=0 SP=1, sel=`0x3a`):
`55 01 3a 12 00 00 00 02 08 00` — matches `esacipher.mode_select_cdb(0x12, 0x208)`.

### 5.3 MODE SENSE — opcode `0x5a`
`ModeSenseSCSIRequest` ctor @ `0x1000c5420` (`ModeSenseSCSIRequest.c`).
Params: `(bool b1, bool b2, int sub_page_field, int sub_page, int x, ushort alloc_len, ulong LUN)`.

| CDB | Value | Source |
|---|---|---|
| `[0]` | `0x5a` | opcode (MODE SENSE) |
| `[1]` | `(b2<<3) | (b1<<4)` | `param_2<<3 | param_1<<4` |
| `[2]` | `(MPH<<6) | sub_page` | `param_3<<6 | param_4` |
| `[3]` | `x` | `param_5` |
| `[4..6]` | `0x00` | zeroed |
| `[7]` | `alloc_len >> 8` | `param_6 >> 8` |
| `[8]` | `alloc_len & 0xff` | `param_6` |
| `[9]` | `0x00` | zeroed |

**Example** (sub `0x12`, alloc `0x200`): `5a 00 00 12 00 00 00 02 00 00` —
matches `esacipher.mode_sense_cdb(0x12, 0x200)`.

### 5.4 ESA system operation — opcode `0xea` (vendor-specific)
`ESASystemOperationRequest` ctor @ `0x1000c56e4` (`ESASystemOperationRequest_1000c56e4.c`).
Params (per `sendSystemOperation` @ `0x1000a33cc` call):
`(reqType, opcode, seq, b5, b6, b7, ushort len, uchar *buf, byte b10, ulong LUN)`.
The `0xea` family carries all the non-mode-page admin operations (§6 opcodes).

| CDB | Value | Source |
|---|---|---|
| `[0]` | `0xea` | vendor-specific opcode |
| `[1]` | `0x10` | constant |
| `[2]` | `(reqType==0) << 7` | direction bit (bit7 = data-in/read) |
| `[3]` | **opcode = `ESA_SYSOPID_*`** | `param_3` |
| `[4]` | `seq` (sequence/count) | `param_4` |
| `[5]` | `0x00` | constant |
| `[6]` | `b7 \| (b5<<6) \| (b6<<5)` | flags byte |
| `[7]` | `len >> 8` (high) | `param_8 >> 8` (byteswapped) |
| `[8]` | `len & 0xff` (low) | `param_8` |
| `[9]` | `b10` | `param_10` |
| — (struct `+0x40`) | LUN | `param_11` — **not** in CDB |

**Example** (STANDBY_ESA, opcode `0x0d`, seq `0x01`, len `0`, b5=0 b6=1 b7=1 → `[6]=0x21`, reqType=1):
`ea 10 00 0d 01 00 21 00 00 00` — matches `esacipher.esa_sysop_cdb(0x0d, 1, 0)`.

All three builders are byte-for-byte in `esacipher.py` and pass self-tests
(`MODE SELECT CDB 55013a12000000020800`, `MODE SENSE  CDB 5a000012000000020000`,
`SYSOP 0xea CDB ea10000d010021000000`).

---

## 6. `ESA_SYSOPID` operations (the `0xea` plane)

The `0xea` CDB carries a single-byte operation id in `CDB[3]` (`ESA_SYSOPID_*`).
Values below are read directly from the literal opcode each caller passes to
`sendSystemOperation`/`execCmd` (verified against the decompiled call sites):

| Opcode | Constant (from trace strings) | Caller (decompiled) | Meaning |
|---|---|---|---|
| `0x0d` | `ESA_SYSOPID_STANDBY_ESA` | `sendSystemOperation.c` (`param_1=='\r'`→STANDBY); `shutdownESA_10008c74c.c:39` `execCmd(0xd,…)` | put the array into standby |
| `0x17` | `ESA_SYSOPID_POWER_OFF_ESA` | `shutdownESA_10008c74c.c:27` `execCmd(0x17,…)` | power the array off |
| `0x20` | `GET_NEXT_UNIQUE_LUN_ID` | `GetNextUniqueLUNID.c` `sendSystemOperation(this,0x20,0,2,param_1,0)` | fetch next free unique LUN id |
| `0x83` | `GET_LUNINFO_EX2` | `getLUNsInfoEx2_1000a4b7c.c:80` `sendSystemOperation(…,0x83,cVar12,0x7c00,pbVar4,0,1)` | enumerate LUNs (extended) |
| `0x84` | `GET_LUN_INITIATOR_EXTRA_INFO` | `getLunInitiatorExtraInfo.c:37` `sendSystemOperation(this,0x84,…,0x7c00,pcVar2,0)` | per-initiator LUN detail |
| — | `POST_USER_EVENT` | `postUserEvent_*` (name from error strings) | post a user event |
| — | `USER_EVENT_LOG` | `getUserEventLog_*` (name from error strings) | read the user event log |

Two opcodes (`POST_USER_EVENT`, `USER_EVENT_LOG`) are identified only by their
`TraceError` string labels in the source (`ESA_SYSOPID_POST_USER_EVENT`,
`ESA_SYSOPID_USER_EVENT_LOG`); their numeric values are not emitted as literals in
the decompiled body (they flow through a runtime-resolved path), so they are listed
by name only — do not assume a number.

### 6.1 Dispatch: `execCmd` → `sendSystemOperation`
`ESASCSISession::execCmd` @ `0x1000a7dce` (`execCmd_1000a7dce.c`) branches on the
`TM::CDBTransferType` argument:
- non-system-operation transfer → the mode-page path (`ModeSelect`/`ModeSense`);
- system operation → `sendSystemOperation(this, param_1[, …])` (the `0xea` path).

`sendSystemOperation` @ `0x1000a33cc` takes a per-session **sequence counter**
(`this[0x70]` incremented under a `CriticalSection`), builds an
`ESASystemOperationRequest(reqType=1, opcode, seq, …)` and issues it through the
session's I/O method table (`this+0x88` → vtable `+0x18`). A 1-byte scratch
`Buffer` is attached (`Buffer::get`) and the LUN is `this[0x90] << 6`.

### 6.2 `CDBTransferType`
The transfer-type enum (`TM::CDBTransferType`) is the discriminator between the
mode-page plane (§5.2/§5.3) and the system-operation plane (§5.4). The
`sendCDB` implementations (`ESABlockDevice::sendCDB` @ `0x10006440e`,
`ESAMPDevice::sendCDB` @ `0x100082aa6`, `ESASCSISession::sendCDB` @ `0x1000a91aa`)
route the 10-byte CDB + data buffer to the underlying iSCSI PDU layer based on
this type and the direction bit (`0xea` CDB `[2]` bit7, §5.4).

---

## 7. Out-of-band shell plane (discovery / login / logout)

Session setup (iSCSI target discovery, login, logout) is **not** done by
DDService64d's own SCSI layer. It shells out to the ATTO **XtendSAN CLI**:

- **Binary path** (from `GetATTOXtendSANcli`, `loginTargets.c`):
  - preferred: `/usr/local/libexec/xtendsancli`
  - fallback:  `/usr/sbin/xtendsancli`
  - capability probe: `<cli> version`

- **Login** — `IScsiControl::loginTargets` @ `0x100048cce` (`loginTargets.c`):
  - command: `xtendsancli loginTargets -address <ip> <target-name>`
  - **success test**: the captured **stderr** contains **neither** `"Login failure"`
    **nor** `"SEVERE"`. (Both substrings are searched via `wcslen`/byte-compare
    loops; if either is present the login is treated as failed.)

- **Logout** — `logoutTargets.c`:
  - command: `xtendsancli logoutTargets -address <ip> <target-name>`

- **Invoked via** `DDServiceRunExternalProgramWithOutput` (captured stdout + stderr),
  which is why success is judged on the *stderr* text rather than an exit code.

### 7.1 Discovery thread
`IScsiAutoDiscoveryThread` (namespace of the iSCSI control layer) runs the
auto-discovery loop. Its function set (`nm`/`c++filt`):

| Symbol @ addr | Role |
|---|---|
| `ThreadProc` @ `0x1000ade40` | loop entry (thread entry point) |
| `AddDiscoveryInfo(_DiscoveryServerInfo*)` @ `0x1000adb3e` | register a discovered target |
| `ClearDiscoveries` @ `0x1000add4c` | reset the discovery set |
| `RemoveDiscoveryInfo(ThreadData const*)` @ `0x1000adc98` | drop one target |
| `HandleTimeoutEvent` @ `0x1000add80` | drop targets that stopped responding |
| `KeepThreadAlive` @ `0x1000adee4` | liveness/idle loop |

Manual discovery IPs are managed through the `eCmd` tokens below
(`AddManualDiscoveryIP`, `Get/RemoveManualDiscoveryIP`). The same pattern has
siblings `DAiDiscoveryThread`, `DNASAutoDiscoveryThread`, `EMPAutoDiscoveryThread`
for the other ATTO transports (DAi / NAS / EMP).

### 7.2 `eCmd` control vocabulary (auth / discovery / LUN / events)
From `analysis/ecmd-vocabulary.txt` (106 tokens total) — the control-plane
commands a client drives the service with:

| Group | Tokens |
|---|---|
| **Auth / initiator** | `eCmdSetCHAP`, `eCmdForceSingleInitiator` |
| **Discovery** | `eCmdAddManualDiscoveryIP`, `eCmdGetManualDiscoveryIPList`, `eCmdRemoveManualDiscoveryIP`, `eCmdEnableAutoDiscovery`, `eCmdIsAutoDiscoveryEnabled` |
| **Session** | `eCmdDeviceLogin`, `eCmdDeviceLogout`, `eCmdDoPoll` |
| **LUN mgmt** | `eCmdCreateLUN`, `eCmdDeleteLUN`, `eCmdFormatLUN`, `eCmdRenameLUN`, `eCmdGetNextUniqueLUNID`, `eCmdGetLunInitatorExtraInfo` |
| **Info / status** | `eCmdGetAllDevicesStatusXML`, `eCmdGetDroboAppsStatus`, `eCmdGetPowerInfo`, `eCmdGetFirmwareInfo`, `eCmdGetEventLogs`, `eCmdGetUserEventLog`, `eCmdPostUserEvent` |
| **Firmware** | `eCmdInstallFirmware`, `eCmdRevertFirmware` |
| **Power** | `eCmdStandby` |

`eCmdStandby` → `ESA_SYSOPID_STANDBY_ESA` (`0x0d`); `eCmdGetUserEventLog` /
`eCmdPostUserEvent` → the `USER_EVENT_LOG` / `POST_USER_EVENT` ops (§6);
`eCmdGetNextUniqueLUNID` → `0x20`; `eCmdGetLunInitatorExtraInfo` → `0x84`.

---

## 8. Putting it together

### 8.1 Typical bring-up sequence (what a client must do)
1. **Resolve target** — auto-discovery (§7.1) or a manual IP
   (`eCmdAddManualDiscoveryIP`); confirm with `xtendsancli … version`.
2. **Login** — `xtendsancli loginTargets -address <ip> <target>`; require stderr
   to lack `"Login failure"` and `"SEVERE"` (§7).
3. **Authenticate (CHAP)** — `MODE SELECT` an `ESASetCHAP` page (sub `0x0a`, §4.2)
   carrying the XOR-obfuscated secret; the target presents CHAP on the iSCSI
   session, the service stores/compares it.
4. **Configure identity** — `MODE SELECT` `ESAiSCSIAdmin` (sub `0x12`/`0x14`,
   §4.1) with the two `0x51`-byte identity strings.
5. **Map LUNs** — `MODE SELECT` `ESALUNMappingInfo` (sub `0x15`, §4.3) per LUN;
   allocate ids via `eCmdGetNextUniqueLUNID` → `ESA_SYSOPID 0x20` (§6).
6. **Read state** — `MODE SENSE` info pages (`ESALUNInfo` `0x04`, `ESALUNInfo2`
   `0x07`, `ESAStatusInfo` `0x09`, `ESAFirmwareInfo` `0x08`, …) and the `0xea`
   ops (`GET_LUNINFO_EX2` `0x83`, `GET_LUN_INITIATOR_EXTRA_INFO` `0x84`).
7. **Tear down** — `logoutTargets`; `eCmdStandby` (`0x0d`) or power-off (`0x17`)
   on shutdown.

### 8.2 Checklist for a replacement iSCSI client
- Build CDBs exactly per §5: LUN **out** of the CDB (SCSIRequest `+0x40`),
  length **big-endian** at `CDB[7..8]`, mode-page envelope `0x7a`/sub/BE-size/`0x01`/payload.
- XOR every identity/credential string with the §2 keystream before `MODE SELECT`,
  reverse after `MODE SENSE` — do **not** substitute a real cipher (the target
  expects this exact LCG).
- Distinguish the two `0xea` planes by `CDB[2]` bit7 (direction) and the opcode
  in `CDB[3]`; keep the per-session sequence counter (§6.1).
- Drive session setup through the `xtendsancli` shell contract (§7) rather than a
  bespoke iSCSI login, since that is the path the service itself verifies.
- Treat the `0x12`/`0x80` sub-page collisions (§3.1) by full-page content, not code alone.

### 8.3 Provenance & caveats
- **Source of truth:** Ghidra 11.4.3 decompilation in `analysis/decompiled/`;
  reference implementation + self-tests in `analysis/esacipher.py` (passing).
- **Byte-exact, verified:** cipher (§2), mode-page envelope (§3), admin/CHAP/LUN-
  mapping/LUN-info layouts (§4), all three CDB families (§5), opcodes `0x0d`,
  `0x17`, `0x20`, `0x83`, `0x84` (§6), shell contract (§7).
- **Name-only (numeric value not emitted as a literal):** `POST_USER_EVENT`,
  `USER_EVENT_LOG` (§6) — do not hard-code a number for these.
- **Record strides for variable-size pages** (§4.4 note) are per-class in their own
  `generate`/`parse` and were not expanded here; decode on demand.
- **Discovery loop body** (`ThreadProc` @ `0x1000ade40`) was not fully expanded in
  this pass; the function *set* and the manual-IP `eCmd`s are confirmed, the inner
  loop mechanics are not.
- All symbol/offset claims reference `nm`/`c++filt` output and the `// <name> @ 0x<addr>`
  headers in the decompiled files; re-derive any offset from those files if the
  binary is rebuilt.





