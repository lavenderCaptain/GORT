# B810i Firmware 2.0.1 — Artifact Inventory & Simulator Assessment

Offline analysis only. **No contact with the live unit was made for
this work, and the live unit must not be upgraded casually** — it is
on 2.0.1 (the version analyzed here) and hosts critical data. A newer
2.0.6 exists publicly; do not apply it to the production unit without
a simulator-verified reason.

## 1. Artifact provenance

| Item | Value |
|---|---|
| Download URL | `https://files.drobo.com/webrelease/b810i/B810i_Firmware_2-0-1.zip` (Drobo file server still serving; mirrored in community GitHub archives, e.g. dhomas1/DroboApps) |
| ZIP SHA-256 | `63dcb3ca94b7238ffec140c59e64cfb9346675526463c83db5936ea4f3728f8a` |
| ZIP size | 21,534,223 bytes |
| Contents | single file `release.B810i.2-0-1.tdf`, 53,644,442 bytes, dated 2021-07-16 |
| TDF SHA-256 | `65826f728c1059c2ab673526d6aac9f0c22dc649c117621049e6603415582877` |
| Release notes | fw 2.0.1 [10.43.116331], Oct 2021: unsafe-power-loss handling, >16TB drive fix, HDD-reported-as-SSD fix, diskpack rules |

The zip and `.tdf` are preserved locally under `analysis/firmware/`
but are **gitignored** (vendor binaries, 75 MB total — see
`.gitignore`). This document + hashes are the tracked record.

## 2. TDF container (TDIH)

- Header at offset 0: BE32 header-length = **556 (0x22c)**, BE32
  component count = **5**, magic `TDIH`, codename **`Heatwave`**,
  product string "Data Robotics Firmware", BE32 total-payload-size
  at +0x2c = 53,643,886 (= filesize − 556). Trailing bytes from
  ~0x3328c99 to EOF are zero padding.
- Components are concatenated, uncompressed, each self-describing:

| # | File offset | Format | Identity | Size |
|---|---|---|---|---|
| 1 | 0x22c | ARM ELF EXEC (ET_EXEC, EM_ARM=40, LE), entry 0x01000000 | **VxWorks 6.8.3 kernel image** — `.text` 0x39aed8 @0x01000000, `.data`, `.bss`, plus **full DWARF + symtab/strtab** (23 sections). Ends exactly at 0x7578b6 | 7,732,906 B |
| 2 | 0x7578b6 | ARM ELF (relocatable-style sections incl. `.rela.*`, `.tls_data`, `.gcc_except_table`) | **VxWorks RTP** (Real-Time Process) application image | ~11.3 MB |
| 3 | 0x12231fa | U-Boot uImage, name `Linux-3.2.96-3`, OS=Linux, arch=ARM, type=kernel, uncompressed, load/entry 0x20008000 | **Linux 3.2.96 kernel** | 3,168,864 B payload |
| 4 | 0x1528c9a | **JFFS2 filesystem image** (node magic 0x1985, 7,618 nodes) | Linux rootfs (see §3) | 31,457,279 B (0x1dfffff) |

(The header count of 5 vs 4 identified components is unresolved —
possibly a header/trailer or padding component; does not affect the
analysis below.)

Evidence for VxWorks: 833 `vxworks` strings; build path
`/home/buildtest/WindRiver_Vx6.8.3/vxworks-6.8/...`; `usrAppInit`,
`RTP/KERNEL` queue messages; BSP strings `esaDMA*`, `esaXOR*`
(device-side ESA engines). This is a **dual-OS design**: VxWorks
(storage/ESA plane, Marvell SoC) + Linux (network/management plane).

## 3. Linux rootfs (JFFS2 component 4)

Extracted read-only with Jefferson (Python). Full extracted paths:
`rootfs_paths.txt` (767 dirents; JFFS2 walk needs resync care —
directory listing should be treated as ~complete, contents extracted
by Jefferson are authoritative).

Key device-side components:

- **`/sbin/iscsiTgt`** — ARM Linux ELF (glibc 2.25, `/lib/ld-linux.so.3`),
  712,816 bytes, SHA-256
  `a935d94a1447463bddb33f4086ad2341f1a100d302a60178791bfb425328579a`.
  `/bin/esa` and `/sbin/esa` are symlinks to it. **This binary
  contains the strings `GORTMGMT` and `DRINETTM`** — it is the
  on-device iSCSI target *and* GORT management server in one C++
  program.
- `/sbin/iscsiTgt` services around it: `iscsiTgt.sh` init, monit
  configs (`iscsiTgt.cfg`, `avahi.cfg`, `dropbear.cfg`, `ntpd.cfg`…),
  logrotate configs, `/etc/avahi/services/{iscsitgt,ssh,sftp-ssh}.service`.
- **Network configuration machinery (Linux side):**
  `/etc/network/{interfaces,bonding.conf,ports.conf,domain.conf.default}`,
  `/etc/netconfig`, `/etc/net_config_all`, `/etc/net_config_one_interface`,
  `/bin/get_network_values`, `/etc/get_port_status`, and
  `/sbin/networking/` scripts: `update_interfaces.sh`, `ifcfg_static.sh`,
  `udhcpc.sh`, `update_resolv.sh`, `update_resolv_udhcpc.sh`,
  `ifcfg_reset.sh`, `reset_config.sh`, `update_hostname.sh`, `ifup/ifdown`.
  → The Linux side fully implements DHCP (udhcpc), static ifcfg,
  bonding config, DNS/resolv updates. Whether the GORTMGMT/ESA
  protocol exposes DHCP/DNS/bonding to Dashboard on a B810i is the
  key open question for the `iscsiTgt` analysis (see §4).
- Boot: `/linuxrc` (busybox), `/sbin/init`, init scripts
  `05-mount_tmp … 50-start_network … 90-umount_filesystems`,
  `iscsiTgt.sh`.
- Platform: busybox suite, dropbear SSH, avahi, monit, ntpd, iostat/
  gnuplot history collectors (`/bin/LX*Graph.sh`, `/etc/lxhistory/*.plot` —
  matches the "Statistics" surface), `ld-2.25` glibc, SELinux policy
  remnants, `/mnt/DroboFS`, `/mnt/DroboNAS` mount points.

## 4. Ghidra spike on `/sbin/iscsiTgt` (Level-2 feasibility proof)

Ghidra 12.2 headless (`ghidra/ghidra_12.2_PUBLIC`), project
`analysis/ghidra_proj/b810i_iscsiTgt` (gitignored, regeneratable).
Auto-analysis succeeded in seconds; the binary is stripped of local
symbols but **exported C++ dynsym names survive: 1,351 functions**.

Byte-search + reference walk for the magic strings (`spike_gort.txt`):

- `GORTMGMT` @ .rodata 0x000b639c, referenced from:
  - `DiscoveryAgent::FillServerInfo(_NetServerInfoGort&)` @0x978b8
  - `EMPDConnection::DoHandleSCSIResp(_EMPDScsiCmd&)` @0x9a9fc
  - `EMPDConnection::ReceiveHeader(_EMPHeader&, int&)` @0x9a5c8
  - `EMPDConnection::SendResponse(unsigned char, unsigned char, char*, unsigned int, int&)` @0x9a6f0
  - `HBConnection::ReceiveHeader` @0xa2a84 / `HBConnection::SendResponse` @0xa2b98
- `DRINETTM` @ .rodata 0x000b674c → `DiscoveryListener::ListenForBroadcast()`
  @0x99900 (disassembly confirms 8-byte memcmp + BE16 length swap at
  payload +0xc — same framing we reverse-engineered from the host side).
- Other relevant exported names: `DiscoveryListener::{Initialize,Run…}`,
  `DiscoveryAgent::{Run, FillPortalInfoList, SendUpdateToHost}`,
  `getNetworkProperty`, `convertIPStrToUInt/convertUIntToIPStr`,
  `getTargetSingleInitiatorMode`, `LinuxSupportExecuteCommand`,
  `PersistentReserveMgr::*`, `iscsiTgtSession*`, `DebugClass::esaPassthroughCommand`.

**Conclusion:** the device-side GORT server is ordinary ARM Linux
C++ in `iscsiTgt`, decompilable with the same workflow used for the
host `DDService64d`. The VxWorks components are *not* needed to
answer protocol/write-semantics questions; they own the storage
plane. (One decompile caveat: `ListenForBroadcast` failed to
decompile in the spike — disassembly fallback worked; expect a few
C++-exception-heavy functions to need cleanup.)

## 5. Simulator assessment (updated)

| Level | What | Feasibility after this inventory |
|---|---|---|
| 1. Protocol simulator server | Standalone stateful TCP 5001 GORTMGMT + UDP 5002 DRINETTM server in Swift (reuse DroboKit codecs + `SimulatedB810iTransport` state), scenario + fault-injection modes (hang pages, event-log cursor, truncation, slow responses) | **High** — codecs and framing already reverse-engineered host-side; pin behavior with read-only golden captures from the live unit + `iscsiTgt` decompilation for quirks |
| 2. Firmware-derived spec | Ghidra the `iscsiTgt` C++ (EMPD/HB connection classes, mode-page handlers, network-property getters/setters) | **High** — spike proves symbols + analysis work; this answers: DHCP/DNS/bonding exposure, write persistence, restart-to-apply, 0x0a/0x0b hang mechanics |
| 3. Emulate real firmware | QEMU system for Marvell SoC + VxWorks drivers, or qemu-arm user emulation of `iscsiTgt` | **Low ROI** — VxWorks board support is a custom-machine project (months). qemu-arm user-mode on `iscsiTgt` alone is conceivable later (it's plain glibc Linux) but it expects real block devices/ESA hardware ioctls; our own Level-1 server reusing its logic is safer and faster |

**Safety thesis unchanged:** Levels 1+2 let us exercise every app
write path (network apply, volume create/rename/delete staging,
standby…) against a faithful fake, including fault cases, without
touching the production unit. They do not prove real-firmware
behavior under power loss mid-write or during relayout — staged
live verification (backup → sacrificial volume/settings → one
change → out-of-band verify) remains mandatory before any write is
trusted on the critical array. Firmware update itself is out of
scope for the live unit entirely.

## 6. Recommended next steps

1. Decompile `EMPDConnection::DoHandleSCSIResp` + mode-page dispatch
   in `iscsiTgt`; document write semantics per sub-page (esp. 0x31
   feature-mask bits: DHCP? bonding? restart-required?) and the
   0x0a/0x0b hang mechanism.
2. Trace `getNetworkProperty` / network setters to the
   `/sbin/networking/*` scripts to map vendor Network Settings
   fields → on-device config files.
3. Build the Level-1 simulator server (Swift, DroboKit-based) with
   fault injection; add read-only golden-capture fixtures from the
   live unit.
4. Point the original Drobo Dashboard + DDService64d at the
   simulator to resolve which network view the B810i loads and to
   cross-check our client byte-for-byte.
5. Only then: redesign DroboControl's Network UI around the vendor
   model (port-object editing, Apply/Revert staging, restart-required
   messaging, Reset to defaults), verified against the simulator.
