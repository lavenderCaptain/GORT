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
from `firmware/release.B810i.2-0-1.tdf` at file offset `0x22c`,
~7.7 MB, unstripped ARM ELF with full symtab + DWARF) and from
`DDService64d` (the macOS service daemon).

---

## 1. The firmware's per-LUN capacity store (the decisive evidence)

The VxWorks storage plane keeps one global array that is the single source of
truth for LUN capacities:

```
symbol          addr         meaning
max_lba_per_lun 0x13b2568    256 × 8-byte entries: [maxLBA (u32), secondValue (u32)], one per LUN index
```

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
tool. It is **not reachable** over iSCSI, GORTMGMT, or any other host channel.

The Linux-side daemon `iscsiTgt` (the GORTMGMT server) contains **no**
max-LBA setter at all — the array lives only in the VxWorks image, and the
Linux side only forwards CDBs across the intercore link.

### Consequence

When a host sends **MODE SELECT 10 (`0x55`) to subpage `0x04` (ESALUNInfo)**
with a record carrying a new `maxCapacity` (this is exactly what
`DroboClient.resizeVolume` sends), the firmware parses and accepts the page
(but see §4 for what it *does* with a 0x04 write) — **it never calls
`msSetMaxLBA`**, so the LBA array is untouched and the LUN's capacity does
not change. The write is, for capacity purposes, **silently ignored**.

The read side is consistent: READ CAPACITY and the LUN v1 page are built
from `msGetMaxLBA`, so a re-read after the write shows the old size.

> Note on confidence: this is a call-graph proof on the exact 2.0.1 image
> that the live units run. The array is initialized (from flash parameters /
> LUN metadata) at boot and at LUN creation; no runtime path other than the
> shell command mutates it. A confirming live test would be: on an *empty*
> LUN, send the 0x04 maxCap write and re-read — the size must stay unchanged.

## 2. What the OEM host service actually uses (DDService64d)

The OEM service never attempts a per-LUN set-size either. Its per-LUN
primitives are create and delete, both `0xea` vendor sysops:

| Op | Sysop | Data-Out payload | Proven in |
|---|---|---|---|
| create LUN | `0x12` | `[be64 size, lunID, 0, be16 uniqueID]` (12 B) | `ESABlockDevice::CreateLUN` @ `0x10006654e` |
| delete LUN | `0x13` | `[be16 uniqueID, lunID, 0]` (4 B) | `ESABlockDevice::DeleteUniqueLUN` @ `0x100064008` |
| **global** resize | `0x0f` | `[be32 newSizeTiB]` (4 B) | `ESASCSISession::resizeLUNS` @ `0x1000a7f78` |

There is **no** set-size / grow / shrink sysop for an individual LUN.
(Verified by full symbol + call-site scan: the only capacity writer on the
wire is `0x0f`.)

### The `0x0f` resize is destructive — it is not a resize in any useful sense

`resizeLUNS` has exactly **one** caller: `ResizePartitionFormat`
(`0x10006b7a2`, the `eCmdFormatLUN` = TMCmd `0x22` branch), and the sequence
is:

```
unmount LUN volumes
→ ResizeLUNs(newSizeTiB)            0x10006ba63   (sysop 0x0f)
→ ESADevice::RemoveAllLUNs          0x10006ba8f   ← deletes EVERY LUN
→ poll for the re-tiled LUNs
→ ESABlockDevice::DoPartitionFormat 0x10006bb69   ← re-formats them
```

OEM trace strings: `"RESIZING LUN SIZE. EXPECT DROBO RESTART"`,
`"OLD LUN SIZE: %d TB"`, `"NEW LUN SIZE: %d TB"`. No formatted LUN
survives; the device restarts. It is the OEM's factory-style
repartition+reformat step, not a data-preserving resize.

### Drive add/remove is a different mechanism (not 0x0f)

Inserting/removing a drive goes through
`ESASCSISession::insertRemoveDrive` @ `0x1000a92fa` → CDB
`5a 08 3a …` (MODE SENSE(10) subpage `0x3a`), and the protected-pool
relayout is done **internally by the firmware**, surfaced only as status bit 9
(`relayoutInProgress`) + `relayoutCount`. Adding a drive grows the pool's
*free* capacity; thin-provisioned LUNs keep their creation-time ceilings —
which is why a used unit legitimately carries LUNs of several different
sizes (live unit 192.168.2.3: 9 LUNs across 2/4/8/16 TiB).

## 3. What DroboControl does about it

| Feature | Wire | Status on fw 2.0.1 |
|---|---|---|
| `DroboClient.resizeVolume` (MODE SELECT `0x04` maxCap write) | `55 01 3a 04 …` + LUN v1 record | **No-op for capacity** (§1) — accepted, then ignored. Kept as the wire-conformant OEM page write; the Volumes-tab resize sheet carries a note to this effect. |
| Create volume | sysop `0x12` | The real "make a LUN of size X" op (app: New Volume…) |
| Delete volume | sysop `0x13` | The real "remove a LUN" op (app: Delete) |
| `DroboClient.resizeLUNs` (sysop `0x0f`) | `ea 10 00 0f <seq> …` + be32 TiB | Destructive global repartition; kept as byte-verified protocol knowledge only (wire-format test `resizeLUNsWireFormat`), **not exposed in the UI** |

**Practical "resize" recipe in the app:** delete the LUN (back up first) and
create a new one at the desired size — the same delete+create the OEM
wizard effectively performs when a volume is rebuilt at a different size.

## 4. What a MODE SELECT `0x04` write *is* used for

Same subpage, different intent: our `addVolume` / `deleteVolume` write a
LUN v1 page (`[0x11, 0x00, lunID, be64 maxCap, be64 usedCap]`) to provision
and un-provision slots — see `b810i_firmware_subpage_matrix.md` §4. Those
writes are byte-conformant but **not yet verified against live firmware**
(no writes have been issued to the production units; read-only safe mode is
the default). What *is* proven: even if such a write is honored for a slot's
lifecycle, the `maxCap` field on an **existing, in-use** LUN is not mutable
through it (§1 — the LBA array has no host-reachable writer).

## 5. If a future firmware changes this

Re-check with one live command on an empty LUN before assuming anything:

1. Read the LUN page (`droboctl probe --pages 0x04`).
2. Send the 0x04 maxCap write (unlock read-only safe mode).
3. Re-read. If the size moved, `msSetMaxLBA` gained a production caller and
   in-place grow is real; if not, this document is still accurate.

## Provenance

- VxWorks ELF: `release.B810i.2-0-1.tdf` @ `0x22c`, 7,732,906 bytes
  (see `B810i_firmware_2-0-1_inventory.md` for TDF layout + hashes).
  Addresses cited are ELF virtual addresses (`0x1000000`-based).
- `iscsiTgt`: firmware daemon extracted from the same TDF
  (stripped ARM ELF, Linux).
- `DDService64d`: repo root; addresses are Mach-O vaddrs.
- Live ground truth (192.168.2.3, fw 2.0.1-era): 9 LUNs, sizes 2.2 / 4.4 /
  8.8 / 17.6 TB decimal (= 2/4/8/16 TiB), pool 71.64 TB decimal;
  sum of LUN maxCapacities 72.57 TB > pool ⇒ capacities are
  thin-provisioning ceilings over one shared protected pool.
