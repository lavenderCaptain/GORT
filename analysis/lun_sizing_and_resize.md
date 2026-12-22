# LUN Sizing & Resize — B810i (firmware 2.0.1)

**Question investigated:** can a single existing LUN be resized (grown) in
place, without deleting it?

**Short answer:** **No.** A LUN's maximum capacity is fixed at creation time
on this generation. No host-issuable command (SCSI CDB, MODE SELECT, or
`0xea` vendor sysop) modifies an existing LUN's capacity. The only per-LUN
"resize" is **delete + create** — which loses the data on that LUN. The one
global resize sysop (`0x0f`) is a destructive repartition that deletes *every*
LUN.

Evidence below is from the firmware 2.0.1 VxWorks storage-plane ELF (extracted
from `release.B810i.2-0-1.tdf` at file offset `0x22c`, ~7.7 MB, unstripped ARM
ELF with full symtab + DWARF) and from `DDService64d` (the macOS service daemon).

---

## 1. The firmware's per-LUN capacity store (the decisive evidence)

The VxWorks storage plane keeps one global array that is the single source of
truth for LUN capacities:

| Symbol | Addr | Meaning |
|---|---|---|
| `max_lba_per_lun` | `0x13b2568` | `256 × 8`-byte entries: `[maxLBA (u32), secondValue (u32)]`, one per LUN index |

Exactly two accessors exist:

| Function | Addr | Body (essentially) | Callers in the entire binary |
|---|---|---|---|
| `msGetMaxLBA(lun)` | `0x128da80` | `return [array + lun*8]` (pair) | **6** — all production read sites: 5 in the intercore SCSI handler (`0x10b3ec8`, `0x10b4e28`, `0x10b4ff4`, `0x10b5248`, `0x10b5fd0`) + `pcieExposeNewLUN` (`0x12a0414`) |
| `msSetMaxLBA(lun, lba, val)` | `0x128dab4` | `[array + lun*8] = (lba, val)` | **1** — `setMaxLbaSc` (`0x107c99c`) only |

`setMaxLbaSc` @ `0x107c940` unpacks an arg struct
`{lunIndex @+0, maxLBA @+4, secondValue @+8}` and forwards to
`msSetMaxLBA`. The `Sc` suffix is the VxWorks naming convention for a
**shell command** — it is registered on the VxWorks console (the same family
as `dumpLuns`, `msGetMaxLUN`, `enableIoSc`), i.e. a firmware-engineer debug
tool. It is **not reachable** over iSCSI, `GORTMGMT`, or any other host channel.

The Linux-side daemon `iscsiTgt` (the `GORTMGMT` server) contains **no**
max-LBA setter at all — the array lives only in the VxWorks image, and the
Linux side only forwards CDBs across the intercore link.

### Consequence

`MODE SELECT(10)` to subpage `0x04` (`ESALUNInfo`) cannot grow or shrink an
existing LUN: on B810i fw 2.0.1 `HAManager::modeSelect` does not even accept
`0x04` (it returns `0x05/0x24` `INVALID FIELD IN CDB`), and `msSetMaxLBA` has
no host-reachable caller. `READ CAPACITY` and LUN tables read from `msGetMaxLBA`,
so an existing LUN's size is immutable after creation.

## 2. What the OEM host service actually uses (`DDService64d`)

The OEM service never attempts a per-LUN set-size either. Its per-LUN
primitives are `0xea` vendor sysops:

| Op | Sysop | Data-Out payload | Proven in |
|---|---|---|---|
| allocate unique ID | `0x20` | Data-In (2 B BE16) | `ESASCSISession::getNextUniqueLUNID` |
| create LUN | `0x12` | `[be64 size, lunID, 0, be16 uniqueID]` (12 B) | `ESABlockDevice::CreateLUN` @ `0x10006654e` |
| partition/format/label LUN | `0x10` | `[be32 lunID, be32 op, be32 subOp, label...]` | `ESASCSISession::partitionFormatESA` |
| delete LUN | `0x13` | `[be16 uniqueID, lunID, 0]` (4 B; fw reads `[2]`) | `ESABlockDevice::DeleteUniqueLUN` @ `0x100064008` |
| **global** resize | `0x0f` | `[be32 newSizeTiB]` (4 B) | `ESASCSISession::resizeLUNS` @ `0x1000a7f78` |

There is **no** set-size / grow / shrink sysop for an individual LUN.
(Verified by full symbol + call-site scan: the only capacity writer on the
wire is `0x0f`.)

### The `0x0f` resize is destructive — it is not a resize in any useful sense

`resizeLUNS` has exactly **one** caller: `ResizePartitionFormat`
(`0x10006b7a2`, the `eCmdFormatLUN` = TMCmd `0x22` branch), and the sequence
is:

```text
unmount LUN volumes
→ ResizeLUNs(newSizeTiB)            0x10006ba63   (sysop 0x0f)
→ ESADevice::RemoveAllLUNs          0x10006ba8f   ← deletes EVERY LUN
→ poll for the re-tiled LUNs
→ ESABlockDevice::DoPartitionFormat 0x10006bb69   ← re-formats them
```

OEM trace strings: `"RESIZING LUN SIZE. EXPECT DROBO RESTART"`,
`"OLD LUN SIZE: %d TB"`, `"NEW LUN SIZE: %d TB"`. No formatted LUN
survives; the device restarts and sets the array unformatted.

### Drive add/remove is a different mechanism (not `0x0f`)

Inserting/removing a drive is handled internally by firmware BeyondRAID
relayout, surfaced via status bit 9 (`relayoutInProgress`) + `relayoutCount`.
Adding a drive grows the pool's *free* capacity; thin-provisioned LUNs keep
their creation-time ceilings — which is why a used unit legitimately carries
LUNs of several different sizes (live unit `192.168.2.3`: 9 LUNs across 2/4/8/16 TiB).

## 3. What `GortControl` & `GortSim` implement

| Feature | Wire | Status |
|---|---|---|
| Create volume (`GortClient.addVolume`) | `0xea 0x20` + `0xea 0x12` + `0xea 0x10` | Real LUN creation at target max capacity (app: New Volume…) |
| Delete volume (`GortClient.deleteVolume`) | `0xea 0x13` | Real LUN removal |
| Format / label LUN (`GortClient.partitionFormatESA`) | `0xea 0x10` (`op=1` format, `op=3` label) | Isolated per-LUN wipe (`op=1`) or label update (`op=3`) |
| `GortClient.resizeLUNs` | `0xea 0x0f` + BE32 TiB | Destructive global repartition; gated in `GortClient`, tested end-to-end against `GortSim` (`SimulatorLoopbackE2ETests`, `Firmware201ConformanceTests`), **excluded from GUI** |

**Practical "resize" recipe in the app:** back up the LUN, delete it, and
create a new one at the desired size.

## Provenance

- VxWorks ELF: `release.B810i.2-0-1.tdf` @ `0x22c`, 7,732,906 bytes
  (see `firmware/B810i_firmware_2-0-1_inventory.md` for TDF layout + hashes).
  Addresses cited are ELF virtual addresses (`0x1000000`-based).
- `iscsiTgt`: firmware daemon extracted from the same TDF (stripped ARM ELF, Linux).
- `DDService64d`: repo root; addresses are Mach-O vaddrs.
- Live read-only ground truth (`192.168.2.3`, fw 2.0.1-era): 9 LUNs, sizes
  2.2 / 4.4 / 8.8 / 17.6 TB decimal (= 2/4/8/16 TiB), pool 71.64 TB decimal;
  sum of LUN `maxCapacity` 72.57 TB > pool ⇒ capacities are thin-provisioning
  ceilings over one shared protected pool.
