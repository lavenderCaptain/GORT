# Original Drobo Dashboard — Functional Inventory

Source material (offline, no device contact):

- `Drobo Dashboard.app` v3.6.1 (in repo root, gitignored vendor bundle)
- 48 XAML view definitions under `Contents/Resources/*.xaml`
- `strings_en.xml` — 1,447 English UI strings (`kUIString_*` keys)
- Icon set under `Contents/Resources/Styles/Default/Icons/`
- Companion host daemon `DDService64d` (already decompiled in this repo;
  see `iscsi_protocol_ref.md` etc.)

**Method/limit:** XAML + strings were mined mechanically: every
`kUIString_*` key referenced by each view was resolved against
`strings_en.xml`, and control counts (Button/TextBox/RadioButton/…)
tallied per view. Several views are empty XAML shells populated from
code-behind at runtime (`DiskSettingsView`, `VolumeManagementView`,
`StatisticsView`, `NotificationsView`, `ReplicationSettingsView`,
`NavigationView`, `ActionTextView`) — their labels are **not** in the
XAML and remain unknown from this pass. The managed code-behind
assemblies are not present as loose files in the bundle.

**Generation caveat:** Drobo Dashboard serves many models. Some views
are NAS-only (Shares/SMB/Time Machine) or B1200i-specific; the view a
B810i actually loads is decided in code-behind/DDService64d and could
not be confirmed from XAML alone. Rows below flag likely applicability
to the B810i; treat NAS/B1200 rows as reference-only until verified.

## 1. Screen inventory

| View (XAML) | Vendor title / purpose | Key controls & strings | B810i? |
|---|---|---|---|
| `AllDevicesView` | Device picker: icons/list, sort by health/name/product, "Looking for connected Drobos…", discovery troubleshooting, DDService-down recovery copy | 6 buttons | ✅ core |
| `DeviceDiscoveryView` | Discovery settings (subnet auto-discovery on/off) | discovery prefs | ✅ |
| `StatusView` | Hardware status browser: Drive Information, Network Ports, Power Supplies, Cooling Fans, Controller Card, Expander Card, Cache Battery, Performance, System Information; prev/next component cycling; "Data Protection: In progress" | ComboBox + 3 buttons | ✅ core — note component categories we don't surface (cache battery, expander card, power supplies are separate 0x36/0x38 pages we already decode) |
| `CapacityView` | Capacity chart + storage usage ("How your storage is being used", transactional tier capacity) | view toggle buttons | ✅ core |
| `StatisticsView` | Performance graphs (XAML shell) — nav icon `logs`/stats exist; data via code | — | ✅ likely |
| `VolumesSharesView` | **Volumes & Shares management**: Add Volume, Remove Volume, Rename Volume, LUN Size, File System, Target Name, Host Name/IP per volume, Single vs Cluster (Multi-Host) format, Apply/Revert all changes pattern, backup volume | 10 buttons, 3 text boxes | ✅ core (shares half is NAS) |
| `FormatView_SelectVolumeSize` | "How large would you like your volume to be?" (max size vs available capacity) | slider/stepper | ✅ |
| `FormatView_PickVolumeName` | Volume naming; "will not be created until you click Apply" | text box | ✅ |
| `FormatView_SelectFormatType` | Format type: **None** (create unformatted), **NTFS**, **Cluster (Multi-Host)** + ATTO XtendSAN / ESX cluster guidance | 3 radios | ✅ (consume-side formatting; our app must *not* do this casually — see §3) |
| `FormatView_ConfirmFormatInfo` | Review + "Press Format to prepare your new volume"; dynamic disk/BitLocker data-loss warning | Confirm Format | ✅ |
| `ToolsView` | **Drobo Operations**: Blink Lights, Restart, Shutdown, Standby, Rename Drobo; **Drobo Repair**: Erase & Factory Reset; Software Updates: Check for Updates, Manual Update (local package) | 10 buttons | ✅ core |
| `GeneralSettingsView` | Drobo Name, **Dual Disk Redundancy** checkbox, **Disk Drive Spindown**, Dim Lights slider | 2 checkboxes + slider | ✅ — vendor copy for redundancy/spindown matches what our UI already shows; vendor workflow is a modal dialog with OK/Cancel (apply-on-OK), not live toggles |
| `iSCSISettingsView` | **Network (iSCSI) Settings**: iSCSI 1 / iSCSI 2, each IP Address + Subnet Mask + Default Gateway + Frame size (MTU), **Reset to defaults** | 8 text boxes | ✅ most likely the B810i network screen — exactly our 2-port Options2 model |
| `B1200NetworkSettingsView` | Network Settings with **click-a-port selection** ("Click on a port to select it. The ports are located on the rear of your Drobo."), DHCP auto/manual, DNS 1/2, MTU, Reset to defaults | 9 text boxes, 2 radios | ⚠️ B1200i generation — but its interaction pattern (select port → edit that port) is the right model for our form |
| `NetworkSettingsView` | NAS network settings: DHCP/manual, DNS 1/2, Default Gateway, MTU, **Workgroup**, **Network Interface Bonding** (Default ALB / 802.3ad), Network Failure Protection, Disable SMB v1 | 11 text boxes, 4 radios, 5 checkboxes | ❌ NAS generations; fields (bonding/DHCP/DNS) are firmware questions for B810i, see firmware inventory |
| `ProiSCSISettingsView` | DroboPro iSCSI: Automatically configure (Default) vs Manual (multi-DroboPro hosts) | 2 radios | ❌ Pro generation |
| `AdminSettingsView` | Admin password protection: username/password/confirm, security question+answer, Enable Drobo Apps | 6 text boxes | ⚠️ likely present on B810i (firmware has admin auth?); our app has nothing here |
| `UserAccountView` / `UserSelectView` / `ForgotPasswordView` / `PasswordResetView` | User accounts, login, password reset via secret answer | 15 controls | ⚠️ account system exists device-side on some models |
| `DeviceAlertSettingsView` | Email alert settings per device: From address, mail server, auth, password, severity radio (critical-only / important / all useful), language | 17 controls | ⚠️ B810i firmware has SMTP/ntp services in rootfs; alerts-on-device unconfirmed |
| `DashboardSettingsView` | **App** preferences: discovery, onscreen alerts (Growl/tray), email alerts, auto-update check, language | 11 controls | app-side equivalent only |
| `DashboardEmailSettingsView` + `…RelaySelection/Configure/Validate…` | Drobo-operated email relay wizard for Dashboard alerts | 11+ controls | ❌ defunct service (Drobo bankrupt 2023) |
| `UserEventLogsView` | Device event log viewer: Filter, From/To date range, entries-per-page, Last updated, Download | — | ✅ — vendor log UI has exactly the filter model we built (category-ish filter + date range + paging) |
| `AdvancedToolsView` | Advanced ops incl. Format / Rename / Blink (tooltips only in XAML) | 7 buttons | ✅ likely diag tools |
| `DiagUploadView` + `HelpAndSupportView` | Diagnostics bundle upload to support, knowledge base, registration | — | ➖ support-era, skip |
| `DroboSyncSettingsView` / `DroboSyncStatusView` / `ReplicationSettingsView` | DroboDR replication: source/target roles, schedule, interval hours, matching passwords | — | ❌ NAS/DR feature set |
| `SharesSettingsView` / `ShareEditView` / `SharesSettingsLDAPView` | SMB shares, Time Machine support, LDAP | — | ❌ NAS only |
| `DroboAppsView` / `DroboAppsDetailsView` | Third-party apps on device (gated by AdminSettings) | — | ➖ skip |
| `DemoModeView` | Demo Mode with "Demo Capacity Multiplier", "Use Demo Settings on Array" | checkbox + textbox | ✅ vendor also shipped a demo mode — precedent for our simulator scenarios |
| `DiskSettingsView`, `VolumeManagementView`, `NotificationsView`, `StatisticsView`, `NavigationView` | Empty-code-behind shells (populated at runtime) | — | unknown from XAML |

Navigation icons present in the bundle: All Devices, Capacity,
DroboCopy, DroboSync, DroboApps, Help, Logs, Notifications, Settings
(+ submenus), Shares/Volumes, Status, Tools (incl. firmware update),
Statistics/charts.

## 2. Vendor workflows worth copying (UX ground truth)

1. **Modal dialogs with OK/Cancel for settings** (`GeneralSettings`,
   `iSCSISettings`, `AdminSettings`, `DeviceAlertSettings` all follow
   this). Changes are edited in a dialog and applied atomically on
   OK — no live toggles, no partial applies. This is the pattern our
   Network redesign should follow (edit form + Review/Apply/Cancel).
2. **Apply/Revert for volumes** (`VolumesSharesView`): edits stage
   locally ("To change these settings, please click Revert and create
   the volume again. Click Apply to create the volume"), **Revert**
   discards, **Apply** commits all changes at once. Exactly the
   dirty-state model our network form is missing.
3. **Port-as-object network editing** (B1200 view): click a physical
   port to select it, then edit its fields. Read view and edit view
   are the *same* object — no duplicate read-only card above a
   separate blank form.
4. **Reset to defaults** button on network screens (`iSCSISettings`,
   `B1200NetworkSettings`) — vendor-sanctioned escape hatch.
5. **Restart-required messaging**: `kUIString_DroboDeviceNetworkSettingsRequireRestart`
   = *"You must restart your %s before these settings are applied."*
   Network changes on the device class are **pending until restart**.
   Our UI's "applied successfully" is therefore misleading; the
   correct model is "saved — restart the Drobo to apply" (to be
   confirmed for B810i specifically against firmware — see
   `firmware/B810i_firmware_2-0-1_inventory.md`).
6. **Format wizard** is 4 gated steps (size → name → type → confirm)
   with the dynamic-disk/BitLocker data-loss warning repeated on
   every step. Destructive flows get repetition + review, not a
   single button.
7. **Event log filtering** (vendor): Filter text + From/To dates +
   paging + Last-updated stamp — validates our Activity screen model;
   ours is already at parity or better.

## 3. Feature gap map: vendor vs DroboControl

| Capability | Vendor | DroboControl today | Notes |
|---|---|---|---|
| Device discovery / connect | ✅ UDP discovery UI | ✅ | parity |
| Status/hardware (PSU, fans, controller/expander cards, cache battery) | ✅ `StatusView` categories | ⚠️ data decoded (0x36/0x37/0x38), not surfaced as components | candidate Overview addition |
| Capacity + usage breakdown | ✅ | ✅ (overbuilt — 4 views of same data) | ours shows more math, less clarity |
| Statistics/performance | ✅ graphs | ⚠️ numeric telemetry card only | graphs = polish item |
| Volumes: add/rename/remove | ✅ Apply/Revert staging | ⚠️ add unreachable (no button), rename/delete immediate | fix staging model |
| Volume format (NTFS/multi-host/none) | ✅ wizard | ❌ | **do not implement casually** — destructive, host-side formatting; simulator-first |
| iSCSI network settings (IP/subnet/gateway/MTU ×2, reset defaults) | ✅ | ⚠️ implemented this session, UX unclear | redesign per §2 |
| DHCP / DNS / bonding on B810i | NAS/B1200 views only | ❌ unknown | firmware rootfs has the Linux-side machinery (`udhcpc`, `bonding.conf`, ifcfg scripts, DNS scripts); whether GORTMGMT exposes it on B810i is a firmware-analysis question |
| General settings (name, redundancy, spindown, dim) | ✅ modal OK/Cancel | ⚠️ rename/brightness work; **redundancy toggle is dead** (local state only) | wire or remove |
| Operations: blink/restart/shutdown/standby | ✅ | ⚠️ blink + standby only | restart/shutdown exist in protocol? verify before adding |
| Firmware update | ✅ check + manual package load | ❌ | **never against the production unit**; simulator research only |
| Erase & Factory Reset / Format device | ✅ (Tools → Drobo Repair) | ❌ | correctly absent; keep absent until simulator-verified |
| Admin password / user accounts | ✅ | ❌ | unknown B810i applicability |
| Email/onscreen alerts | ✅ (relay defunct) | ⚠️ local notifications only | menu-helper covers local case |
| Event logs (device) | ✅ filtered viewer + download | ✅ | parity |
| Diagnostics upload | ✅ | ❌ | support-era, skip |
| Demo mode | ✅ capacity multiplier demo | ✅ scenarios | parity |

## 4. Terminology to reuse (vendor copy, verbatim where useful)

- "Frame size (MTU)" — vendor label for MTU (ours says "MTU", fine either way)
- "Automatically assign IP settings (DHCP)" / "Manually assign an IP address (Advanced Users)"
- "Network (iSCSI) Settings", "iSCSI 1 / iSCSI 2"
- "Reset to defaults"
- "You must restart your Drobo before these settings are applied."
- "Apply" / "Revert" for staged volume changes
- "Blink Lights" (ours: "Blink LEDs" — vendor's word is Lights)
- Dual Disk Redundancy / Disk Drive Spindown descriptions in
  `GeneralSettingsView` are the source of the copy our UI already uses.

## 5. Unknowns / next evidence needed

- Which view `DDService64d`/Dashboard loads for a B810i (iSCSISettings
  vs B1200NetworkSettings vs NetworkSettings) — needs the Dashboard
  code-behind or a captured session against a simulator.
- Whether B810i GORTMGMT exposes DHCP/DNS/bonding (firmware `esa`
  binary analysis, in progress — see firmware inventory).
- Labels inside the code-behind-only views (DiskSettings,
  VolumeManagement, Statistics, Notifications).
- Whether admin-password/accounts exist on B810i firmware.
