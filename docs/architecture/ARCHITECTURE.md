# Architecture: processes, trust boundaries, folders

Read for: any change that crosses a process boundary (engine ↔ tray ↔ control helper ↔ installer), touches permissions,
or adds a component. Details per area: [engine/DETECTION.md](../engine/DETECTION.md),
[engine/COMMANDS_AND_IPC.md](../engine/COMMANDS_AND_IPC.md), [engine/WAIL2BAN.md](../engine/WAIL2BAN.md),
[DATA_FILES.md](DATA_FILES.md), [tray/TRAY_GUI.md](../tray/TRAY_GUI.md).

## 1. Two folders
| Folder | Role |
|---|---|
| `<repo>\` | **Development**: source, docs, build pipeline, `compiled\FreeEDR-Setup.exe`. All edits and build outputs happen here |
| `C:\Program Files\FreeEDR\` | **Production**: the installation (`EdrPaths.DefaultRoot`, the 64-bit Program Files folder). Written only by the installer, the engine and the elevated helper. Admin-only; every account reads it and has its own private tray folder `user\<SID>\` |

Outside these two folders there are only Windows integrations: the Sysmon service and driver, the **FreeEDR** service,
the `HKLM\...\Run` value, the all-users "FreeEDR" shortcuts, the Settings > Apps entry, Wail2Ban's firewall rules,
Defender settings, the Application event source `wail2ban`, and each account's notification registration
(`HKCU\Software\Classes\AppUserModelId\FreeEDR.Tray` and the notification link `HKCU\Software\Classes\freeedr-tray`, written
by that account's tray). The uninstaller removes or restores
each of them except the per-account notification registration, which is harmless and left in place
([install/UNINSTALL.md](../install/UNINSTALL.md)).

## 2. How it works
```
                    ┌──────────────── SYSTEM: Windows service "FreeEDR" (FreeEDR-Engine.exe) ────────────────┐
 Windows event logs │ EventSubscription (wevtapi, bookmarks) ──► one queue ──► main loop (batches of 50)        │
  • Sysmon          │  ├─ Realtime: Sysmon record → own-process trust → allows → IOC → YARA worker → event     │
  • Security        │  ├─ Wail2Ban: failed logon → count per IP → firewall block 5^n min (or report only)       │
    4625 / 4624     │  ├─ Logins: successful network/RDP logon from a public IP → "Was this you?"              │
  • RdpCoreTS 140   │  ├─ DefenderEvents: 1116 / 1121 / 1122 / 1123 / 1124                                      │
  • Defender        │  ├─ Scanner (background task): IOC feed, Hayabusa/Sigma, OSV, tool versions             │
                    │  ├─ Health: Sysmon service+driver+rule set, watcher restart, heartbeat every 15 s       │
                    │  └─ Commands (own thread): pipe \\.\pipe\FreeEDR-Engine (control\ / inbox\ offline)       │
                    │  Workers: firewall (bans, expiry), maintenance (Defender status, Sysmon, IOC list)        │
                    │  NetWatch (async loop): TCP connections + DNS cache + VPN gateways vs. data\netrep\ lists │
                    └───────────┬─────────────────────────────────────────────────────▲──────────────────────┘
                                │ data\events.jsonl, status.json, cve-current.json     │ control\*.json
                                ▼                                                      │
   FreeEDR-Tray.exe (each signed-in account, unelevated) ──── UAC ────► FreeEDR-Control.exe (elevated, validates)
        ├─ inbox\*.json (resume, scan-now)
        └─ clipboard check (own thread) ── pipe "clipboard" finding ──► engine writes the alert
```
* **Monitor-only by default.** Only the engine's Enforce worker (`Edr.Engine\Enforce.cs`) stops a process, locks a file
  away (admin-only `data\enforce-quarantine\`) or adds an outbound block, and only for a part the user switched to Enforce
  (UAC + helper confirmation). Wail2Ban's inbound firewall rules are switchable to report-only (`wail2ban.block`).
* **Backend and frontend are separate processes.** The engine (service, SYSTEM) never depends on a dashboard: a crashed
  or hung dashboard cannot stop it; Windows restarts the service on failure, and Windows restarts a crashed or hung
  dashboard (`RegisterApplicationRestart`; a deliberate exit or an installer stop does not). When the dashboard cannot
  reach the engine, Home shows "The FreeEDR engine is not responding" with *Restart engine* and *Open engine log*.
* **Native IPC.** Requests and change notices go over the engine's named pipe `\\.\pipe\FreeEDR-Engine`; the caller is
  identified by its Windows token; per-account connection caps keep one account from taking it from the others.
  `control\` / `inbox\` remain only as the offline queue, read by worker threads with `Native\DropFile` (no link
  followed, no oplock waited on, at most 64 KB), never by the main loop
  ([engine/COMMANDS_AND_IPC.md](../engine/COMMANDS_AND_IPC.md) §1-2). `events.jsonl` / `status.json` stay the engine's
  data store; the engine is the only writer of `events.jsonl`, which is admin-only: each dashboard reads its own
  account's copy in `data\views\<SID>\` ([DATA_FILES.md](DATA_FILES.md) §5).
* **Least privilege.** The engine stays LocalSystem (Security log, firewall, Defender, Sysmon need it) but its service
  keeps only the privileges in `EdrPaths.EnginePrivileges` (no SeDebug, SeTcb, SeLoadDriver, SeBackup, SeRestore,
  SeTakeOwnership, ...) and has its own service SID (`NT SERVICE\FreeEDR`). It never lends the computer account's
  network sign-in: it opens no program on a network path (`Native\LocalPath`) and sends no credentials to a web proxy
  (`Tools.ProxyCredentials`; fifth architecture audit 2026-11-20).
* **One validation gate.** `PatternRules.IsValidCommand/IsValidOp` (Edr.Core) runs in the elevated helper before a request
  is written and in the engine before it is executed; the tray's own checks are advisory.
* **UAC is not consent to a payload.** Any unelevated process can start the helper, so the helper shows the decoded
  request in its own elevated confirmation (default No; the whole request or the helper refuses it) and always uses the installed folder (no `--root` in the helper
  or the installer) ([engine/COMMANDS_AND_IPC.md](../engine/COMMANDS_AND_IPC.md) §2).
* **Evidence survives a cleared log.** The engine copies the important Windows logs to the admin-only (protected DACL)
  `data\archive\` in the background and reports any log clear live ([engine/DETECTION.md](../engine/DETECTION.md) §1).
* **Setup has a window, not a console.** FreeEDR-Installer.exe uses Avalonia with the dashboard's theme (Theme.axaml
  linked from Edr.Tray); the pinned tools ship inside Setup ([install/INSTALLATION.md](../install/INSTALLATION.md) §2).
* **Tamper evidence, not tamper prevention.** An administrator can always stop or remove FreeEDR (Windows has no
  protected-service mode for it); FreeEDR makes sure that is seen: unplanned engine stops, Sysmon stops or rule
  changes, tamper commands, each part's own health check (heartbeat file through Sysmon, start types, audit policy,
  Defender, scanner hashes, scan schedule) and sealed settings (HMAC with a SYSTEM-only key; foreign edits are put back)
  all raise alerts ([engine/DETECTION.md](../engine/DETECTION.md) §5; application-security audit 7). Accounts can write only
  `inbox\` and their own `user\<SID>\`, and neither lets them run programs.
* **Untrusted-input parsers are sandboxed.** YARA, Hayabusa's event-log scan and OSV-Scanner run at low integrity with
  no privileges in a Job object (`Native\Sandbox`), never with the engine's SYSTEM rights: a restricted token whose
  restricting SIDs are Everyone, Authenticated Users, Users and RESTRICTED (plus, for a scanned file or folder, the
  ordinary account that owns it), so they read only what accounts may read, never what only SYSTEM or the
  Administrators may (second architecture audit 2026-11-15, finding 2); their only writable place is `data\sandbox\`
  (labelled low integrity, SYSTEM + Administrators + RESTRICTED) ([engine/DETECTION.md](../engine/DETECTION.md) §3, §4).
  The sandbox fails closed (a scanner that cannot start isolated is not run) and its output is capped while it is read.
* **Readers cannot lock the engine out.** Every account may read most of the install folder; the engine holds its own
  files open (appends never wait; a DELETE + read guard on each JSON file it writes), so another program's open must
  share read, write and delete, and replaces go by handle with POSIX semantics
  ([DATA_FILES.md](DATA_FILES.md) §5; third architecture audit 2026-11-16).
* **Clipboard and network checks stay out of the way.** Each dashboard checks its own account's clipboard on a
  below-normal background thread that only reads the change counter until something new is copied, then reads the text
  once; copy and paste never wait for it. The engine checks connections, DNS names and VPN gateways in its own async loop
  (cancelled when the service stops) against offline lists that ship with Setup; it goes online only for the daily list update and RDAP owner look-ups, each
  of which can be switched off for air-gapped PCs ([engine/DETECTION.md](../engine/DETECTION.md) §10, §11).
* **NativeAOT.** All four programs are self-contained native executables; JSON is handled with `JsonNode` and the UI is
  built in code, so nothing depends on reflection.

## 3. Processes and trust
| Process | Account | Started by | May write |
|---|---|---|---|
| FreeEDR-Engine.exe | LocalSystem | service manager (automatic, restart on failure) | everything under the install folder, firewall rules, Defender allows |
| FreeEDR-Control.exe | an administrator (UAC) | the tray (`runas`) | `control\`, `config\edr-config.json` (set-config), service control, tools (update-tool), factory reset |
| FreeEDR-Installer.exe | an administrator | FreeEDR-Setup.exe / Settings > Apps | everything it installs (§1) |
| FreeEDR-Tray.exe | each signed-in user, unelevated | `HKLM\...\Run`, Start menu | `user\<SID>\`, `inbox\`, its HKCU notification registration |

**Own-process trust** (`OwnProcess.Check`): FreeEDR's executables are identified by their exact path under the admin-only
install folder. Their children are trusted only when they run elevated (engine/helper/installer) or are one of the
programs the tray starts (Explorer, Notepad, winget, Defender's scanner, cmd/conhost, Windows Terminal). A command line
that only names FreeEDR's programs is reported as "Command line imitates FreeEDR's own scripts".

## 4. Kernel objects and names
| Name | Use |
|---|---|
| `Global\FreeEDR-Engine` | engine single instance (ACL: SYSTEM + Administrators) |
| `\\.\pipe\FreeEDR-Engine` | the engine's request / notification pipe (owner SYSTEM/Administrators, local only) |
| `Local\FreeEDR-Tray`, `Local\FreeEDR-Tray-Show`, `Local\FreeEDR-Tray-Exit` | one tray per session, "show the dashboard", installer-driven exit (`-Dev` suffix with `--dev`) |
| Service `FreeEDR` | the engine |
| AppUserModelID `FreeEDR.Tray` | native notifications |
| Event source `wail2ban` | Application log (1000 ban, 1001 ban failed, 2000 unban, 3000 forensic audit, 4000 alerts could not be written to events.jsonl) |

## 5. Permissions (set by the installer)
Owner Administrators; Administrators + SYSTEM full; Users read+execute. Exceptions (`inbox\`, `user\<SID>\`, the
admin-only files and folders, `data\views\<SID>\`, `data\sandbox\`; re-applied by the engine at start): canonical list in
[install/INSTALLATION.md](../install/INSTALLATION.md) §0.1.
