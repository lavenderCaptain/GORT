# B810i Analysis Handoff Bundle

Everything gathered during the (abandoned) simulator effort, preserved
for a fresh analysis elsewhere. The production B810i units were never
written to during this work — all interaction was read-only probes
and discovery handshakes. **Do not point any write tooling at the
real units without a verified backup.**

## Layout

```
b810i-analysis-handoff/
├── README.md              ← this file
├── firmware/
│   ├── B810i_Firmware_2-0-1.zip          (21 MB, sha256 in inventory doc)
│   ├── release.B810i.2-0-1.tdf           (53 MB TDIH "Heatwave" container)
│   ├── iscsiTgt                          (extracted device daemon, ARM Linux)
│   └── rootfs_paths.txt                  (JFFS2 directory listing, 767 entries)
├── rootfs_extracted -> ../../<tmp>/rootfs_out   (symlink to Jefferson extraction;
│                                                  re-extract from rootfs.jffs2 if gone)
├── captures/
│   ├── real_192.168.2.3.bin              (310-byte GORTMGMT discovery packet, live unit 1)
│   ├── real_192.168.2.4.bin              (byte-identical to .3 — same serial field)
│   └── ours_*.bin                        (simulator packets at various fix stages)
├── ghidra-scripts/        (Spike*.java — headless Ghidra dumps used below)
├── ghidra-outputs/        (disassembly dumps: SpikeGort/Net/Disc/Reg…)
└── docs/
    ├── B810i_firmware_2-0-1_inventory.md (TDF anatomy, VxWorks+Linux dual-OS, iscsiTgt)
    ├── original_dashboard_inventory.md   (vendor app feature/workflow inventory)
    ├── iscsi_protocol_ref.md             (ESA pages, CDBs, host decompile notes)
    ├── tm_socket_protocol_ref.md         (DRINETTM/DRIDDSVC/ACK framing, eCmd routing)
    ├── local_scsi_protocol_ref.md
    ├── b810i_firmware_subpage_matrix.md  (live probe results per sub-page)
    ├── lun_sizing_and_resize.md          (LUN capacity is fixed at creation; 0x04
    │                                       writes ignored; delete+create = real resize)
    └── ecmd-*.txt                        (104-entry eCmd table, confirmed node names)
```

Ghidra projects themselves (`analysis/ghidra_proj/`, ~109 MB) were
deliberately **not** copied — they regenerate from the binaries with
the scripts in `ghidra-scripts/` on any machine with Ghidra 12.x.
To recreate: `analyzeHeadless <proj> drobo_iscsi -import DDService64d`
then re-run the Spike* post-scripts. Note: on macOS/arm64 there is
no native decompiler binary in Ghidra 12.2 (linux_x86_64/win_x86_64
only), so all dumps are disassembly; run on Linux x86_64 for
pseudocode.

## Firmware (2.0.1) in one paragraph

`release.B810i.2-0-1.tdf` is a `TDIH` container, codename **Heatwave**,
holding concatenated uncompressed components: (1) VxWorks 6.8.3
kernel ELF (ARM, full DWARF+symtab — storage plane), (2) VxWorks RTP
app image, (3) Linux 3.2.96 kernel uImage, (4) JFFS2 rootfs (~31 MB,
glbc 2.25, busybox). The Linux side runs **`/sbin/iscsiTgt`** (712 KB
C++, stripped but dynsym names intact, 1,351 functions) which is both
the iSCSI target and the GORTMGMT management server; `/bin/esa` and
`/sbin/esa` symlink to it. Storage commands flow Linux→VxWorks over
`/dev/shared_mem` intercore IPC. Python/Jefferson extracts the JFFS2
cleanly (`pip install jefferson`, needs Python ≤3.13). Full details:
`docs/B810i_firmware_2-0-1_inventory.md`.

## Discovery — how the vendor daemon actually finds devices

This consumed the most effort; recording it precisely so nobody
re-derives it:

1. `DDService64d` (host daemon, TCP 4502 for GUI, ephemeral TCP
   **49228** for discovery) broadcasts a 306-byte UDP probe to
   `255.255.255.255:5002` / subnet broadcast. Probe layout:
   `DRINETTM` + BE16 callback port... actually: `[0:8]=DRINETTM`,
   `[8:12]=host IPv4 BE`, `[12:14]=callback TCP port BE16`,
   `[14:18]=0x36 BE32`, serviceID at `0x12`, initiator name at `0x32`.
2. The **device connects back over TCP** to `(source IP, callback
   port)` and sends a **310-byte `GORTMGMT` packet**. Its `DRINETTM`
   branch in the daemon *discards* packets — only the GORTMGMT shape
   registers (the UDP-reply path only our own client understands).
3. Packet layout (pinned byte-for-byte from live captures, see
   `captures/`): magic, version bytes `00 00 01 29` at +9, **serial**
   at +0xd (not the display name), flags `04` at **+0x110**, iface
   count at +0x115, `0x18` at +0x119, then up to 4 network records
   at +0x11a (6 bytes each: BE32 IP + BE16 port 5001), tail
   `03 03 02 00` at +0x132.
4. Daemon `NetDiscoveryAgent::HandleTimeoutEvent` then runs a
   manual-discovery gate chain ending in
   `IsManualDiscoveryIPEnabled(selectedIP)`, which returns the
   `NetDiscoveryAgent+0x2bc` auto-discovery byte — **constructor-
   initialized to 0**, raised only by the GUI via
   `eCmdEnableAutoDiscovery` (53) / `DAiSCSIManager::EnableAutoDiscovery`
   → `StartPolling`. With it 0, *every* auto-discovered packet is
   discarded ("Throwing away discovery…") — proven by replaying even
   genuine captured packets: accepted at TCP level, never registered,
   never polled. Manual entries (`eCmdAddManualDiscoveryIP` 55, GUI
   "Manual Drobo Discovery") bypass the gate.
5. `EMPAutoDiscoveryThread::ProcessLogin` dials records in order
   `+0x126 → +0x120 → +0x11a` (count≠4) / `+0x12c` first (count==4);
   a stale record pointing at another live unit hijacks the login.
   `getESADevice(serial)` early-return means one successful (mis)registration
   sticks until daemon restart.

## Simulator status (abandoned — see repo history)

A Swift fake-B810i (`drobod-sim`) was built: real GORTMGMT server +
DRINETTM discovery + persistent state + fault injection. It works
perfectly with our own clients (DroboControl/droboctl, incl. all
write paths, verified end-to-end). It never appeared in vendor
Dashboard on any machine — per §Discovery above, the blocker is this
daemon's auto-discovery state, **not** the (now byte-verified)
packet. The simulator code has been **removed** from the working
tree per operator instruction; the in-app `SimulatedB810iTransport`
(device-core refactor) also removed. Rebuilding costs ~1 day given
the notes here and in `docs/`.

## Suggested starting points for a fresh analysis

- **`iscsiTgt` decompilation (Linux x86_64 + Ghidra decompiler):**
  `EMPDConnection::DoHandleSCSIResp`, `HBConnection::*`,
  `DiscoveryAgent::FillServerInfo` — the device-side ground truth for
  GORTMGMT + mode-page write semantics (DHCP/bonding/DNS exposure,
  restart-required behaviour, 0x0a/0x0b hang mechanics).
- **VxWorks kernel ELF** (component 1 of the TDF): full DWARF is
  present; `esaDMA*`/`esaXOR*` BSP symbols survive. The storage plane
  matters only for a data-recovery scenario.
- **DDService64d `StartPolling`** (0x1000aeb4c): what actually enables
  auto-discovery at GUI connect time, and which pref drives it.

## Safety

Production units live at 192.168.2.3 / 192.168.2.4 (fw 2.0.1) hosting
critical data. Discovery handshakes and read-only polls are safe;
**writes, Format, Erase & Factory Reset, and firmware update must
never be pointed at them** without a verified backup and a
simulator-proven procedure. (2.0.6 firmware exists publicly; not
applied here.)
