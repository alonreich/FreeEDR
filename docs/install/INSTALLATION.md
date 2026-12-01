# Installation: target end state, prerequisites, what the installer does, verification

Read for: changes to `src\Edr.Setup` (FreeEDR-Installer.exe), `build\installer\FreeEDR-Setup.iss`, permissions,
Defender/firewall settings, the service, tray start entries, or the post-install checks. Uninstall:
[UNINSTALL.md](UNINSTALL.md). Build gates and the test loop: [agents/AGENT_WORKFLOW.md](../agents/AGENT_WORKFLOW.md).

Never run the installer or uninstaller on the owner's PC without their approval.

## 0. Target end state (acceptance checklist)
1. `C:\Program Files\FreeEDR` exists with the layout in [architecture/DATA_FILES.md](../architecture/DATA_FILES.md), owner
   Administrators. Administrators and SYSTEM: full control; BUILTIN\Users (every account, unelevated): read and execute.
   Exceptions: `inbox\` lets Users write and delete (requests are written as `.tmp` and renamed) but not run programs;
   `user\` can only be listed by Users, and each account's own `user\<SID>\` is modifiable by that account only, without
   the right to run programs from it (created by the installer and the engine, never by users; the engine re-applies
   both at start; application-security audit 7); a `quarantine\` left by versions before 2026-11-06 stays SYSTEM + Administrators only;
   `data\archive\`, `data\velociraptor\`, Setup's `data\backup-*\`, `data\hayabusa_last_scan.csv`,
   `data\events.jsonl` (+ `events-*.jsonl`), `data\cve-current.json` and `config\ioc-feed.key` are SYSTEM + Administrators
   only (copies of admin-only logs, Velociraptor's keys, backups of `config\`, raw Sigma hits, every account's activity,
   a malware-list key); `data\views\<SID>\` (each account's own event view, written only by the engine) adds read for
   that account and is left out of Setup's permission reset; `data\sandbox\` is SYSTEM + Administrators + RESTRICTED. The files
   (`EdrPaths.AdminOnlyFiles`) are locked again after the permission reset and at every engine start.
2. `bin\FreeEDR-Engine.exe`, `bin\FreeEDR-Control.exe`, `bin\FreeEDR-Installer.exe`, `bin\tray\FreeEDR-Tray.exe` (+ its
   three native DLLs), the tools (`bin\hayabusa\hayabusa.exe`, `bin\yara64.exe`, `bin\yarac64.exe`, `bin\osv-scanner.exe`,
   `bin\velociraptor.exe`, each SHA256-pinned), `config\`, `rules\`, `docs\`, `README.md`, `version.txt`.
3. Windows service **FreeEDR** ("FreeEDR engine"): LocalSystem, automatic start, own process, restarts after 10 s / 30 s /
   60 s on failure (also on non-crash failures), service SID type unrestricted, **required privileges** only
   `EdrPaths.EnginePrivileges` (SeChangeNotify, SeCreateGlobal, SeImpersonate, SeAssignPrimaryToken, SeIncreaseQuota,
   SeSecurity; `sc qprivs FreeEDR`). Running.
4. Sysmon64 service and SysmonDrv driver running with `config\sysmonconfig.xml` (the template with `{ROOT}` replaced).
5. Tray: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\FreeEDR Tray` = `"C:\Program Files\FreeEDR\bin\tray\FreeEDR-Tray.exe"`;
   all-users Start menu shortcut "FreeEDR" (and desktop, unless unticked in the setup window or `/NoDesktopIcon=1`), target `FreeEDR-Tray.exe --show`.
6. Microsoft Defender (defenderMode `audit`, the default): 14 of the 16 ASR rules FreeEDR manages in audit mode; the two
   slow ones (prevalence/age cloud check, advanced ransomware) and Controlled folder access are added only with `deep`
   (Settings > Microsoft Defender > Deep audit; then also Epic/Fortnite/Easy Anti-Cheat allowed through Controlled folder
   access), and an earlier FreeEDR's audit setting of them is taken back - never lower than what was set before the first
   install. A Defender path + process exclusion for the exact files of FreeEDR's four programs only (`bin\FreeEDR-Engine.exe`,
   `bin\FreeEDR-Control.exe`, `bin\FreeEDR-Installer.exe`, `bin\tray\FreeEDR-Tray.exe`; `Defender.ExcludeOwnPrograms`), so a
   machine-learning false positive cannot quarantine them (recorded as `managed.json` `ownExclusions`, plus
   `engineExclusion` for older uninstallers). The copy Setup runs from `setup-src\bin\` is not excluded (Setup runs no
   PowerShell), so Defender can still flag it during an install; the dashboard then shows it as FreeEDR's own program.
   **No** threat-ID allow: the allow of 2147731250 (Trojan:Win32/Bearfoos.A!ml)
   that versions before 2026-11-13 set for an Inno Setup false positive allowed real trojans with that detection too;
   Setup always removes it (`Defender.DropSetupThreatAllow`; a `preinstall.json` that lists it does not prove it predates
   FreeEDR, because the PowerShell versions set it before that record was made). An unsigned dev Setup
   may be flagged by Defender until the build is code-signed (P18).
   defenderMode `untouched`: none of this.
7. Firewall: "Remote Desktop - Shadow (TCP-In)" disabled. Wail2Ban creates its own inbound block rules at run time.
   Event log `Microsoft-Windows-TaskScheduler/Operational` on (switched on by Setup when it was off).
8. Application event source `wail2ban` registered. Settings > Apps entry "FreeEDR" with the version.
9. `data\status.json` heartbeat fresh, every part `on`, `mode` = `detect-only`.

## 1. Prerequisites
* **Target PC**: Windows 10 1809+ / 11, x64 (Setup refuses ARM64), Microsoft Defender. The pinned tools and a seed of
  the malware hash list ship inside Setup, so the only download during install is Sysmon from download.sysinternals.com
  (when Sysmon is not installed yet: Microsoft's license does not allow shipping it). Later, only updates are downloaded
  (github.com / api.github.com for tool updates and Hayabusa rules, the IOC feed). The Windows proxy settings are used.
  No .NET runtime is needed.
* **Build PC**: .NET 10 SDK (`winget install Microsoft.DotNet.SDK.10`), Visual Studio 2022 Build Tools with the C++
  workload (NativeAOT linker), Inno Setup 6.3+ (`winget install JRSoftware.InnoSetup`). Optional: a code-signing
  certificate ([agents/AGENT_WORKFLOW.md](../agents/AGENT_WORKFLOW.md) §3).

## 2. Running it
* `compiled\FreeEDR-Setup.exe` or the release download (one UAC prompt). Unattended: `/VERYSILENT [/NoDesktopIcon=1] [/Clean=1]
  [/ReplaceSysmonConfig=1] [/AllowDowngrade=1]`. Updates: the dashboard downloads, checks and starts the same Setup
  (Settings > FreeEDR updates, [tray/TRAY_GUI.md](../tray/TRAY_GUI.md)).
* **No silent downgrade**: Setup's `InitializeSetup` compares its version with the installed one (`version.txt`, else
  the Apps entry's `DisplayVersion`). Older than installed: it asks (default No); unattended it stops unless
  `/AllowDowngrade=1`. A confirmed downgrade passes `--allow-downgrade`; without it the installer refuses too. Dev
  builds are versioned `0.yyMM.ddHH.mm`, so installing one over a release always asks.
* Setup shows no wizard pages of its own: it unpacks to the admin-only `C:\Program Files\FreeEDR\setup-src` and runs
  `setup-src\bin\FreeEDR-Installer.exe install --source <setup-src> --version <v>`, whose **setup window** (Avalonia, the
  dashboard's theme, no console) does the rest, then deletes `setup-src`:
  * **Choose**: a first install shows what FreeEDR is and the desktop-icon choice. When FreeEDR is already installed it
    offers **Upgrade, keep everything** (default: only the programs change) or **Clean install, start fresh**
    (`FactoryReset.Apply(everything)`: settings, allow lists, verdicts, Wail2Ban bans, events, logs, scan results, the
    event archive, backups, every account's dashboard state and the learning week; Defender allows added from the
    dashboard are removed; kept: `data\preinstall.json` / `managed.json`, which the uninstaller needs, and a legacy
    `quarantine\`). A foreign Sysmon configuration must be ticked for replacement before Install is enabled.
  * **Progress**: every step with OK / WARN lines as they happen; the window cannot be closed while it works.
  * **Result**: success / rolled back / failed, with the log path.
* Exit codes of the installer: 0 SUCCESS, 3 ROLLED BACK, 1 FAILED, 4 cancelled in the window; Setup returns 0 only for
  SUCCESS. After a failed, cancelled or rolled-back upgrade Setup rewrites the Apps entry's `DisplayVersion` from
  `version.txt`, so Settings > Apps names the version that really runs. After any install the installer writes the
  measured folder size (KB) to the entry's `EstimatedSize`. Cancelling a first install leaves only Setup's Apps entry: its Uninstall changes no Windows setting (the
  uninstaller sees that nothing was set up). Cancelling an upgrade leaves the installed version as it was.
* The installer can also be run directly (elevated): `FreeEDR-Installer.exe install [--source <folder>] [--silent]
  [--no-desktop-icon] [--replace-sysmon-config] [--clean] [--version <text>] [--allow-downgrade]`; `--silent` runs headless (log only).
  Development: `FreeEDR-Installer.exe --screenshot <dir>` renders the window's three pages to PNG and installs nothing
  (`__COMPAT_LAYER=RunAsInvoker` starts it without UAC).
* Log: `C:\Program Files\FreeEDR\install.log` (copy in `%TEMP%\FreeEDR-install.log`).

## 3. What the installer does (Installer.cs, in this order)
1. **Pre-flight**: elevated, x64, all setup files present; refuses a Sysmon installed under another service name; needs
   `--replace-sysmon-config` (ticked in the window, or `/ReplaceSysmonConfig=1`) to replace a foreign Sysmon configuration;
   refuses an older `--version` than `version.txt` without `--allow-downgrade` (nothing is stopped or changed).
2. **Stops the running version**: the service, the scheduled tasks of the PowerShell versions (`FreeEDR`, `EDR`, legacy
   Wail2Ban/LocalEDR tasks are disabled), every account's tray (exit event, then by process), FreeEDR's tools.
3. **Backup** (before a clean install erases anything) to `data\backup-<time>`: the programs (`bin\FreeEDR-*.exe`,
   `bin\tray\`), the tools this upgrade replaces (`Tools.KeepInstalled` false), all of `config\` (settings, allow and
   block lists, Sysmon config), `rules\*.yar`, `docs\`, `README.md`, `version.txt` and the PowerShell scripts of an older
   version; the newest 3 backups are kept. Then `data\upgrade-pending.json` records the backup, the from/to versions
   and the installer's process id. When that file is already there (an earlier upgrade was interrupted, for example by
   a power cut), its backup is kept as the roll-back point instead of backing up the half-replaced files.
4. **Clean install only** (`--clean` on an existing install): `FactoryReset.Apply(everything: true)`, as above.
5. **Copies the files** from `setup-src` (not the tools and `seed\`, see step 7); writes `version.txt`.
6. **Baseline** (first install only): `data\preinstall.json` records Defender's ASR rules, Controlled folder access,
   allowed apps, ASR exclusions, threat-ID actions, the RDP shadow rule, a foreign Sysmon (its config is exported to
   `data\sysmon-original.reg`) and whether the event source existed.
7. **Tools**: a tool is kept when it matches its pinned SHA256, or (Velociraptor, updatable from the dashboard) when it
   is signed by its pinned publisher and not older than the pin (`Tools.KeepInstalled`). Any other tool (missing, or an
   unsigned tool that differs from the new pin) is copied from the setup package and its SHA256 checked again. Only a
   package without the tool (a dev build without `obj\tools-cache`, or the `FreeEDR-Update.exe` package the
   dashboard uses) downloads it from GitHub (pinned SHA256 of the release file, `ToolSpec.AssetSha256`; YARA's
   `yarac64.exe` has its own pin). The build embeds the tools
   (`build\EdrBuild` EmbedTools: pinned SHA256, cached in `obj\tools-cache`) and writes `docs\THIRD_PARTY_NOTICES.txt`.
8. **Sysmon**: downloads Sysmon.zip from Sysinternals when Sysmon is not installed, checks the Microsoft signature,
   renders the config, installs (`-i`) or updates (`-c`); a rejected config is rolled back to the previous one.
9. **Settings**: loads `edr-config.json` strictly (a damaged file is restored from `.bak`), sets `installedAt` once
   (the tray's learning week), removes PowerShell-itself allows for all rules (E15) and old whole-folder game allows,
   switches the recommended trusted apps on **once** (only for apps found), rewrites hardened profiles that are on, adds
   new default profiles once; the first IOC list comes from the package's `seed\ioc_sha256.txt` (downloaded only when
   the package has none); registers the event source.
10. **Permissions** as in §0, in this order: first `inbox\` (Users W+D), `user\` (Users list-only) and each
   `user\<SID>\` (modify for that account) get a protected ACL through `Native\SafeAcl.SetFolder` (by handle, never
   through a link, nothing inside them changed); then `icacls` on the root only (owner Administrators, inheritance
   reset, Users read-only; the propagation stops at those protected folders); then `SafeAcl.ResetTree` gives every other
   file and folder below the root owner Administrators and inherited permissions only, skipping links and hard-linked
   files (no `icacls /T`: it follows junctions; architecture audit 2026-11-15); then the admin-only folders and files
   (`Native.AdminOnly`).
11. **Defender** per defenderMode (§0.6); **firewall**: disables the RDP shadow rule. `data\managed.json` records the ASR
    rules, Controlled folder access apps, shortcuts, service and old tasks FreeEDR touched (lists only grow).
    **Event logs** (`WinEventLogs.TurnOn`): `Microsoft-Windows-TaskScheduler/Operational` (off by default in Windows; the
    event archive and its scheduled-task events need it) is switched on with `wevtutil sl <log> /e:true` only when it
    is off, and recorded in `managed.json` `enabledLogs`; a log already on is left alone and not recorded.
12. **Service** FreeEDR created or updated (§0.3); **tray** Run value and shortcuts; per-user Run values of old versions
    are removed from every account's hive.
13. **Verify**: restarts the service, waits up to 90 s for a fresh heartbeat, checks every part (engine, Sysmon, Wail2Ban,
    YARA rules compiled, Hayabusa, OSV-Scanner, all tools). All OK: removes the old scheduled tasks and PowerShell scripts
    and leftover `C:\EDR`, `C:\LocalEDR`, `C:\Wail2Ban`; result SUCCESS. Otherwise **roll-back**: the backed-up programs
    (and Sysmon config) are restored; after a PowerShell version the service is removed and its scheduled task and tray
    start come back; result ROLLED BACK. The roll-back restores everything step 3 saved (programs, replaced tools,
    `config\`, `rules\*.yar`, `docs\`, `README.md`, `version.txt`), deletes `data\rules.yarc` (the old engine compiles its
    own rules) and re-applies the old Sysmon config. Any exception during the install (not only the expected I/O and
    download errors) also rolls back. A successful install or roll-back deletes `data\upgrade-pending.json`; an
    incomplete roll-back keeps it, so the next Setup run rolls back from the same backup. A success also deletes the
    downloaded installers of that version or older in every `user\<SID>\update\`.
14. **Starts the tray** for every signed-in account (a one-shot scheduled task for the Users group, unelevated) with a
    notification of the result. This runs after every outcome once the trays were stopped (success, failed check, or an
    error with roll-back), so the dashboard always comes back. Stopping FreeEDR's processes spares the downloaded
    installer the dashboard started (`user\*\update\`) and the unpacked `setup-src\`.

A first install that fails is not rolled back step by step: Settings > Apps > FreeEDR > Uninstall removes what it set up.

Network threat lists: Setup copies `seed\netrep\` (address ranges and malicious domains, fetched by the build) to
`data\netrep\` when there are none yet or the package's copy is newer (`Installer.SeedNetLists`), so an offline or
air-gapped PC has them at once; the engine refreshes them daily when it can reach the internet
([engine/DETECTION.md](../engine/DETECTION.md) §10). Nothing outside the install folder changes.

## 4. Verification after an install
```
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-Tests.ps1     # unelevated; 05-Live checks the installed copy
Get-Service FreeEDR, Sysmon64
Get-Content "C:\Program Files\FreeEDR\data\status.json"
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='wail2ban'} -MaxEvents 5
```
Then: dashboard opens from the Start menu; Settings ▸ *Send a harmless test alert* appears in Activity within seconds
(rule "PowerShell download or in-memory execution").
