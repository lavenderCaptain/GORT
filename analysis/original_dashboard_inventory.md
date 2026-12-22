# Original Drobo Dashboard — Functional Inventory

Source material (offline, no device contact):

- `Drobo Dashboard.app` v3.6.1 (in repo root, gitignored vendor bundle)
- 48 XAML view definitions under `Contents/Resources/*.xaml`
- `strings_en.xml` — 1,447 English UI strings (`kUIString_*` keys)
- Icon set under `Contents/Resources/Styles/Default/Icons/`
- Companion host daemon `DDService64d` (used as offline reference for `iscsi_protocol_ref.md` etc.)

**Method/limit:** XAML + strings were mined mechanically: every
`kUIString_*` key referenced by each view was resolved against
`strings_en.xml`, and control counts (Button/TextBox/RadioButton/…)
tallied per view. Several views are empty XAML shells populated from
code-behind at runtime (`DiskSettingsView`, `VolumeManagementView`,
`StatisticsView`, `NotificationsView`, `ReplicationSettingsView`,
`NavigationView`, `ActionTextView`).

**Generation caveat:** Drobo Dashboard serves many models. Some views
are NAS-only (Shares/SMB/Time Machine) or B1200i-specific.

## 1. Screen inventory

| View (XAML) | Vendor title / purpose | Key controls & strings | B810i? |
|---|---|---|---|
| `AllDevicesView` | Device picker: icons/list, sort by health/name/product, "Looking for connected Drobos…", discovery troubleshooting | 6 buttons | ✅ core |
| `DeviceDiscoveryView` | Discovery settings (subnet auto-discovery on/off) | discovery prefs | ✅ |
| `StatusView` | Hardware status browser: Drive Information, Network Ports, Power Supplies, Cooling Fans, Controller Card, Expander Card, Cache Battery, Performance, System Information; "Data Protection: In progress" | ComboBox + 3 buttons | ✅ core |
| `CapacityView` | Capacity chart + storage usage ("How your storage is being used", tier capacity) | view toggle buttons | ✅ core |
| `StatisticsView` | Performance graphs (XAML shell) | — | ✅ |
| `VolumesSharesView` | **Volumes & Shares management**: Add Volume, Remove Volume, Rename Volume, LUN Size, File System, Target Name, Single vs Cluster (Multi-Host) format | 10 buttons, 3 text boxes | ✅ core (shares half is NAS) |
| `FormatView_SelectVolumeSize` | "How large would you like your volume to be?" | slider/stepper | ✅ |
| `FormatView_PickVolumeName` | Volume naming | text box | ✅ |
| `FormatView_SelectFormatType` | Format type: **None** (unformatted), **NTFS**, **Cluster (Multi-Host)** | 3 radios | ✅ (host-side FS format) |
| `FormatView_ConfirmFormatInfo` | Review + "Press Format to prepare your new volume" | Confirm Format | ✅ |
| `ToolsView` | **Drobo Operations**: Blink Lights, Restart, Shutdown, Standby, Rename Drobo; **Drobo Repair**: Erase & Factory Reset; Software Updates | 10 buttons | ✅ core |
| `GeneralSettingsView` | Drobo Name, **Dual Disk Redundancy**, **Disk Drive Spindown**, Dim Lights slider | 2 checkboxes + slider | ✅ |
| `iSCSISettingsView` | **Network (iSCSI) Settings**: iSCSI 1 / iSCSI 2, IP Address + Subnet Mask + Default Gateway + Frame size (MTU), **Reset to defaults** | 8 text boxes | ✅ B810i network screen (`0x32`) |
| `B1200NetworkSettingsView` | Network Settings with click-a-port selection, DHCP auto/manual, DNS 1/2, MTU | 9 text boxes, 2 radios | ⚠️ B1200i generation |
| `NetworkSettingsView` | NAS network settings (SMB/Workgroup/ALB/802.3ad bonding) | 11 text boxes, 4 radios, 5 checkboxes | ❌ NAS generations |
| `ProiSCSISettingsView` | DroboPro iSCSI: Auto vs Manual | 2 radios | ❌ Pro generation |
| `AdminSettingsView` | Admin password protection | 6 text boxes | ⚠️ protocol exists (`0x55 0x12`/`0x14`) |
| `UserAccountView` / `UserSelectView` / `ForgotPasswordView` / `PasswordResetView` | User accounts / login / password reset | 15 controls | ⚠️ optional OEM account system |
| `DeviceAlertSettingsView` | Email alert settings per device | 17 controls | ⚠️ OEM SMTP/alert UI |
| `DashboardSettingsView` | **App** preferences: discovery, onscreen alerts, auto-update, language | 11 controls | app-side equivalent |
| `DashboardEmailSettingsView` + relay wizard | Drobo-operated email relay wizard | 11+ controls | ❌ defunct service (Drobo bankrupt 2023) |
| `UserEventLogsView` | Device event log viewer (`0xea 0x22`): filter, date range, export | — | ✅ |
| `AdvancedToolsView` | Advanced ops incl. Format / Rename / Blink | 7 buttons | ✅ |
| `DiagUploadView` + `HelpAndSupportView` | Diagnostics upload to support, KB, registration | — | ➖ support-era, skip |
| `DroboSyncSettingsView` / `DroboSyncStatusView` / `ReplicationSettingsView` | DroboDR replication | — | ❌ NAS/DR only |
| `SharesSettingsView` / `ShareEditView` / `SharesSettingsLDAPView` | SMB shares, Time Machine, LDAP | — | ❌ NAS only |
| `DroboAppsView` / `DroboAppsDetailsView` | Third-party apps on device | — | ➖ skip |
| `DemoModeView` | Demo Mode with simulated capacity/devices | checkbox + textbox | ✅ |

## 2. Vendor workflows worth keeping

1. **Apply / confirmation for settings & destructive actions:** Changes are edited and submitted deliberately with Read-Only Safe Mode locked by default.
2. **Restart-required notice for network settings:** B810i network changes take effect after restart (`kUIString_DroboDeviceNetworkSettingsRequireRestart`).
3. **Destructive gating:** `formatAllVolumes` (`0xea 0x02`) and `resizeLUNs` (`0xea 0x0f`) wipe all data and are intentionally excluded from the GUI.

## 3. Feature gap map: vendor vs `GortControl`

| Capability | Vendor | `GortControl` today | Notes |
|---|---|---|---|
| Device discovery / connect | ✅ UDP discovery UI | ✅ UDP 5002 + TCP callback + manual IP (`SIM`/`LIVE` badges) | parity (simulator-tested; manual connect & passive discovery live-safe) |
| Status / bezel / drive inspector | ✅ `StatusView` + chassis LEDs | ✅ Interactive 1×8 B810i bezel, Bay Inspector (`0x35`), System Info (`0x33`), Performance (`0x34`) | extended `0x36`/`0x37`/`0x38` pages also decoded in `GortKit` |
| Capacity + usage breakdown | ✅ Capacity donut + Usage bar | ✅ Capacity \| Usage toggle (alert ticks, BeyondRAID stacked bar, LED bar readout) | parity |
| Statistics / performance | ✅ graphs | ✅ Live IOPS / Read / Write / SSD Tier IOPS inspector (`0x34`) | numeric readout implemented; time-series graph is optional polish |
| Volumes: add / rename / delete / single-initiator | ✅ | ✅ Add (`0xea 0x20`+`0x12`+`0x10`), Rename (`0x55 0x0d`), Delete (`0xea 0x13`), Single-Initiator (`0x55 0x0b`) | full parity; verified over loopback TCP against `GortSim` |
| Volume format (on-device label vs host FS) | ✅ wizard (incl. host NTFS/HFS+) | ⚠️ Device `partitionFormatESA` (`0xea 0x10`) in `GortClient` (auto-run on create); host FS formatting left to macOS Disk Utility | safer than auto-formatting host volumes |
| iSCSI network settings (Port 1 & 2 IP/mask/gateway/MTU) | ✅ `iSCSISettingsView` | ✅ `NetworkConfigSheet` over `0x32` (independent Port 1/2 config or disable) | verified against `GortSim` |
| General settings (name, redundancy, spin-down, dim, alerts, scrub) | ✅ `GeneralSettingsView` | ✅ Rename (`0x55 0x05`), Dim (`0xea 0x18`), Dual-Disk Redundancy + Spin-Down (`0x55 0x31`), Alert Thresholds + Scrub (`0x55 0x30`) | full parity; verified against `GortSim` |
| Operations: blink / restart / shutdown / standby | ✅ `ToolsView` | ✅ Blink LEDs (`0xea 0x06`), Restart (`0xea 0x03`), Shut Down (`0xea 0x17`+`0x0d`) | verified against `GortSim` |
| Firmware update | ✅ check + local package | ❌ out of scope | intentionally absent for production safety |
| Erase & Factory Reset / Global LUN Resize | ✅ Tools → Drobo Repair | ⚠️ `GortClient` protocol-only (`0xea 0x02` / `0xea 0x0f`), omitted from GUI | tested end-to-end vs `GortSim` only |
| CHAP / Admin credentials | ✅ optional sheets | ⚠️ Protocol codecs & `GortClient` (`0x55 0x0a`/`0x12`/`0x14`) implemented & sim-tested | not needed in everyday GUI |
| Email / onscreen alerts | ✅ (relay defunct) | ✅ Local macOS notifications + `GortMenuHelper` login item | modern local equivalent |
| Event logs (device) | ✅ filtered viewer + download | ✅ `EventLogSectionView` (`0xea 0x22`) + App Safety Log + file export | parity |
| Demo mode | ✅ | ✅ Offline `SimulatedB810iTransport` scenarios + standalone `gortsim` with Sim Lab fault injection | parity+ |
