# FreeEDR: project structure and agent entry point

Read for: every session, first. Then read ONLY the docs the routing table (§4) names for your task. Each doc under
`docs\` starts with a "Read for:" line, so you can stop early if it does not apply. Paths below are from the repository root.

**Private data.** Keys, passwords, real names and real settings are never in the repository. If needed, they are in
`..\Projects_Sensitive_Data\FreeEDR\` (its `README.md` says what each file is for).

**What FreeEDR is.** Free single-PC EDR + Wail2Ban for Windows 10/11 x64, built from free tools (Sysmon, YARA,
Hayabusa/Sigma, OSV-Scanner, Velociraptor, Microsoft Defender). MONITOR-ONLY BY DEFAULT: it detects, explains and logs.
A part the user switches to Enforce (Running programs, Malware, Network & sign-ins; owner decision 2026-11-30) ends what
it catches and locks the file away (restorable). Also enforcing: Wail2Ban (inbound firewall bans of addresses that keep
failing to sign in; can be switched to report-only) and ports the user closes from an open-port alert.
C# 14 / .NET 10, every program NativeAOT (no runtime to install):

| Program | Role |
|---|---|
| `FreeEDR-Engine.exe` | Windows service "FreeEDR" (LocalSystem): detection, Wail2Ban, scans, health |
| `FreeEDR-Tray.exe` | Avalonia dashboard + tray icon, unelevated, one per signed-in account |
| `FreeEDR-Control.exe` | elevated helper (UAC): validates one request from the tray, drops it into `control\` |
| `FreeEDR-Installer.exe` | install / upgrade / repair / uninstall (run by `FreeEDR-Setup.exe` and Settings > Apps) |

Installed to `C:\Program Files\FreeEDR` (admin-only).

## 1. Hard rules (every session)
* After EVERY code change: `dev_build.cmd` (through cmd.exe, full path; all gates pass), then UNELEVATED
  `powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-Tests.ps1`.
  Read `tests\results\last-run.txt`, look into EVERY FAIL and WARN, report the TEST RESULT line and every SKIP that
  left your change untested. A FAIL means the change is not done.
* Never run `compiled\FreeEDR-Setup.exe` or `FreeEDR-Installer.exe` (install/uninstall) on the owner's PC without
  explicit approval (they change Defender, firewall, Sysmon, the service, the registry).
* Edit only in this repository, never in `C:\Program Files\FreeEDR`.
* Keep docs true: a change to documented behaviour updates the routed doc in the same change. A new doc gets a
  "Read for:" line and a row in §4.
* Known FAILs/WARNs before you start: `docs\history\STATUS.md` (do not chase those). It also lists what is in progress
  and the owner steps still pending (for example the SignPath code-signing setup).
* Every code change adds its entry to `docs\CHANGELOG.md` under "## Unreleased": a plain-English line under "What's new
  for you" and a line under "Technical" (the build fails without one once a release tag exists). Never edit a released
  section; releases promote Unreleased (`docs\agents\AGENT_WORKFLOW.md` §3a).
* Full loop, build gates, test suites and design rules: `docs\agents\AGENT_WORKFLOW.md` (ALWAYS read it when you edit files).

## 2. CI/CD flow for agents
* The full per-change loop (git status, edit, docs + changelog, comment removal, build, tests, leak check, commit and
  push, report): `docs\agents\AGENT_WORKFLOW.md` §2. Short form: `AGENTS.md`.
* Build gates: data files/encodings -> C# tests -> NativeAOT publish of 4 programs -> live tray self-test -> staging
  (+signing) -> Inno Setup. Test suites: 01-Sanity 02-Unit 03-FalsePositive 04-PenTest 05-Live.
* Install only with the owner's approval, then re-run the tests (05-Live checks the installed copy).
* `.github\workflows\ci.yml` runs the C# tests on every push to main.
* Commit and push: `AGENTS.md` step 8. Releases: only the owner, with `.github\workflows\release.yml`
  (Actions > Release: changelog promotion, build, tests, verified draft, publish, five newest installers kept; tick
  "Dry run" to prove the whole path without publishing).

## 3. Repository map
**Product** (`src\`, solution `src\EdrTray.sln`; shared settings `src\Directory.Build.props`, versions
`src\Directory.Packages.props`; `src\global.json` (test runner: Microsoft Testing Platform), `src\publish.ps1` (manual
NativeAOT publish))
* `Edr.Core\` shared library: paths (EdrPaths), settings (EdrConfig), durable JSON (JsonFile), events (EventWriter),
  validation of allows and commands (PatternRules), trusted-app profiles (Profiles), allow decisions + own-process trust
  (Detection, OwnProcess), Defender settings (Defender), tools and downloads (Tools), dashboard model (ModelBuilder,
  EdrInputs, Catalog, Hints, Actions, Summary), winget results and publisher download pages (WingetResult, WingetPage),
  the dashboard's state (TrayState), per-account event views (EventViews), Forensics (Velociraptor with a one-time
  password), pipe client + ACL (EnginePipe), drop-folder writer + notes to the engine (CommandDrop, EngineNote), secret
  hiding (SecretScrub), credential-leak scan (SecretScan), clipboard rules (ClipboardRules), Ask AI privacy masking
  (PromptMask), glossary (Glossary), closable ports (Doors), update-row locations (ItemLocation), network threat lists
  (NetReputation: NetFeeds) + VPN identification (NetIdentity), FreeEDR's own updates (AppRelease, UpdateSignature), app
  uninstall plans (Uninstaller),
  `Native\` (wevtapi event subscriptions (EventLog: EventSubscription), services, firewall, Authenticode, process
  snapshot, Sandbox, DropFile: untrusted drop files without following links or waiting on oplocks, FileHandles: guarded
  handles and POSIX-semantics renames, NetTable: TCP table + DNS cache, ClipboardReader, ConsoleInput: a secret typed
  through a pseudo console, LocalGroups, SafeAcl: ACLs by handle without following links, AdminOnly, Dpapi, LogExport,
  ConfirmWindow: the helper's own confirmation window, AiAutoPaste: Ask AI's UI Automation readiness check, then Ctrl+V
  and Enter)
* `Edr.Engine\` FreeEDR-Engine.exe: Engine (main loop, watchers, health, status), Context (Gate, Outside, FirewallGate),
  Background (firewall + maintenance workers), Archive (event-log copy in `data\archive\`), Realtime (Sysmon + IOC +
  YARA), Wail2Ban, DefenderEvents, Scanner (IOC feed, Hayabusa, OSV, tool versions), Sweep (start-up check, Open doors),
  NetWatch (network threat lists + VPN gateways, async loop), ClipboardReports (pipe-only clipboard findings), Commands,
  Stores, CommandIntake (`control\` + `inbox\` on worker threads), PipeServer (`\\.\pipe\FreeEDR-Engine`: requests +
  change notices, per-account caps)
* `Edr.Control\` FreeEDR-Control.exe (requireAdministrator)
* `Edr.Setup\` FreeEDR-Installer.exe (requireAdministrator): Installer, Uninstaller, SetupWindow (Avalonia, the tray's
  Theme.axaml linked; upgrade vs clean install)
* `Edr.Tray\` FreeEDR-Tray.exe: App (tray icon, tick, notifications), MainWindow, Theme.axaml, Controller, `Views\`
  (Home, ListPage for the module tabs + Everything, Allowed, Settings, DetailView, IncidentWindow, ActionBar,
  UpdatePanel, Dialogs, Ui), `Services\` (Commands, Notifier, Preferences/Insights, WingetCheck, AppUpdater,
  ClipboardWatch, Locations: program path / folder / PIDs of update rows)
* `Edr.Core.Tests\` xUnit v3: rules, detection, Sysmon corpus, golden dashboard models (`Fixtures\`), engine internals

**Installed data**
* `config\sysmonconfig.template.xml` Sysmon rules (`{ROOT}` placeholder)
* `rules\custom_edr.yar`, `rules\ransomware.yar` YARA rules (ASCII, no BOM)
* `README.md`, `docs\user\USER_GUIDE.md`, `docs\install\INSTALLATION.md`, `docs\install\UNINSTALL.md` installed docs

**License and signing**
* `LICENSE` GPL-3.0 (owner decision 2026-11-25); shipped as `docs\LICENSE.txt` in every install
* `build\signpath\` SignPath artifact configurations (`programs.xml`, `installers.xml`) for the free code signing by
  SignPath Foundation (release workflow, staged build: `docs\agents\AGENT_WORKFLOW.md` §3)

**Build (development only)**
* `dev.cmd` / `dev_build.cmd` / `build.cmd`: one identical argument-free wrapper -> `build\Bootstrap.ps1` ->
  `build\RepoBuild` (`build\app.json`). dev_build = every gate via `build\ci-build.cmd --dev`; build = preflight (red
  RELEASE BLOCKED banner) then starts the Release workflow (GitHub builds, signs, publishes)
* `build\ci-build.cmd` internal: runs `build\EdrBuild` with switches (used by dev_build and the Release workflow)
* `build\EdrBuild\` C# build pipeline (Gates.cs: data files, tests, NativeAOT publish, signing); writes `build.log`
* `build\installer\FreeEDR-Setup.iss` Inno Setup script (Settings > Apps entry, runs FreeEDR-Installer.exe)
* `build\env.cmd`, `nuget.config` keep temp files / NuGet caches in `obj\`
* `dev.cmd`, `build\DevRun.ps1` developer runner for the tray
* `compiled\FreeEDR-Setup.exe` the single-file installer (release builds also make `compiled\FreeEDR-Update.exe`: the
  same programs without the bundled tools, used by the dashboard's update)
* `obj\`, `build.log` build output (safe to delete)
* `developer_tools\` developer utilities (scorch-earth uninstaller, code exporter, console font)
* `developer_tools\Find_and_Remove_Comments.cmd` comment remover, no switches: lists the comments in uncommitted files,
  then asks y/n (shared tool of the Sanitization project)
* `developer_tools\Sanitize_Check.cmd` leak check before every commit: only what the next push would newly publish
* `developer_tools\Privacy-Scan.ps1` + `privacy-allow.txt` privacy guard: fails on this PC's account / PC / host name,
  SID, LAN IP, real e-mails, unlisted public IPs, real SIDs, notes about a real PC and live-PC dumps. Run by the build
  ([Privacy] gate) and `.githooks\` (pre-commit, pre-push; the build sets core.hooksPath). Both hooks then run
  `.githooks\leak-check`, the leak check shared by all projects (master copy: Sanitization\developer_tools\git-hooks).
  Extra private terms: `..\Projects_Sensitive_Data\FreeEDR\private-terms.txt` (update-signing key: its `keys\` folder; override: `FREEEDR_SENSITIVE_DIR`)
* The legacy PowerShell scripts (EDR-*.ps1, Install-EDR.ps1, Uninstall-EDR.ps1) were deleted from the repository on
  2026-11-06 (git history has them); the installer still removes them from an older install.

**Tests**
* `tests\Run-Tests.ps1` the mandatory test bundle (PowerShell runner; builds and runs the C# tests once);
  `tests\data\process-corpus.json` = everyday/attack command lines; `tests\results\` (git-ignored)

**Agent files**
* `docs\README.md` this entry point
* `AGENTS.md`, `CLAUDE.md` short root stubs that point here (tools auto-load them from the root; tests check them)
* `project_structure.txt` one-line pointer here (also the repository-root marker the build and tests look for)

**Documentation (`docs\`)**

| Doc | Content |
|---|---|
| `agents\AGENT_WORKFLOW.md` | build -> test -> report loop, gates, suites, code signing, design rules |
| `architecture\ARCHITECTURE.md` | processes, trust boundaries, permissions, kernel object names |
| `architecture\DATA_FILES.md` | every file in C:\Program Files\FreeEDR, settings, engine<->tray file contract |
| `engine\DETECTION.md` | blades, severities, real-time pipeline, scan, Defender, health, allow schema, trusted-app profiles, Sysmon config, known detection gaps |
| `engine\COMMANDS_AND_IPC.md` | control\ + inbox\, verbs, validation gate, pause/audit, verdicts |
| `engine\WAIL2BAN.md` | failed logons, bans, escalation, report-only mode, internet logins, strikes file |
| `tray\TRAY_GUI.md` | FreeEDR-Tray.exe: pages, actions, notifications, insights, theme, dev modes |
| `install\INSTALLATION.md` | acceptance checklist, prerequisites, installer steps, ACLs, Defender, service |
| `install\UNINSTALL.md` | what the uninstaller removes / restores |
| `user\USER_GUIDE.md` | end-user guide: Home, module tabs, Everything, trusted apps, settings, limits |
| `reference\POWERSHELL_PITFALLS.md` | NativeAOT / Avalonia / Windows pitfalls, and PowerShell 5.1 ones for the tests |
| `history\STATUS.md` | open items, last test result, what is not verified yet |
| `history\DECISIONS.md` | review findings (C1, E2, W7, Q11, A4, P1-P20, ...), owner decisions, audit log |
| `history\TRAY_REWRITE_PLAN.md` | history of the C# migration (completed 2026-11-06) |
| `CHANGELOG.md` | release notes: "## Unreleased" + released sections |

## 4. Routing table: task -> what to read
Always when editing files: `agents\AGENT_WORKFLOW.md` + `history\STATUS.md`.
Always when writing PowerShell (tests) or NativeAOT code: `reference\POWERSHELL_PITFALLS.md`.

| Task | Read | Optional |
|---|---|---|
| Real-time / Sysmon rule / IOC / YARA / Sigma / CVE | `engine\DETECTION.md` | `architecture\DATA_FILES.md` |
| Trusted-app profiles or allow (exclusion) logic | `engine\DETECTION.md` (6, 7) | `engine\COMMANDS_AND_IPC.md` |
| Engine commands, FreeEDR-Control.exe, pause, verdicts | `engine\COMMANDS_AND_IPC.md` | `engine\DETECTION.md` (6) |
| Wail2Ban / logon events / firewall bans | `engine\WAIL2BAN.md` | - |
| Engine loop, performance, watchers, health | `engine\DETECTION.md` (3, 5) | `architecture\ARCHITECTURE.md` |
| Files, JSON persistence, settings, status.json | `architecture\DATA_FILES.md` | - |
| Permissions / trust boundaries / new component | `architecture\ARCHITECTURE.md` | `install\INSTALLATION.md` (4) |
| Tray / dashboard (`src\Edr.Tray`) | `tray\TRAY_GUI.md`, `user\USER_GUIDE.md` | `architecture\DATA_FILES.md` (3) |
| Installer / Setup / Defender / service / ACL | `install\INSTALLATION.md` | `install\UNINSTALL.md` |
| Uninstaller | `install\UNINSTALL.md` | `install\INSTALLATION.md` |
| Build pipeline / tests / code signing / versions | `agents\AGENT_WORKFLOW.md` | - |
| Releases, changelog, FreeEDR's own update check | `agents\AGENT_WORKFLOW.md` (3, 3a), `CHANGELOG.md` | `tray\TRAY_GUI.md` |
| End-user docs / README | `user\USER_GUIDE.md` | - |
| "Why is it like this?" / a finding ID | `history\DECISIONS.md` | `history\TRAY_REWRITE_PLAN.md` |

## 5. Key invariants (short form; details in the routed docs)
* Monitor-only by default: only `Edr.Engine\Enforce.cs` may stop a process or lock a file away, and only for a part the
  user switched to Enforce (`enforceMode`), never core Windows / FreeEDR / Microsoft-signed Windows files. Other
  enforcement: Wail2Ban bans and ports the user closes from an open-port alert (`close-door`, after a warning).
* The engine (SYSTEM) must never stop: every step inside Engine.Safely; the service restarts itself on failure.
* The tray is unelevated: reads the install folder, writes only `user\<SID>\` and `inbox\` (and its own notification
  registration under HKCU). Every weakening change goes UAC -> FreeEDR-Control.exe -> `control\` -> PatternRules
  validation again in the engine. `inbox\` accepts only resume / scan-now. The confirmation shows the whole request or
  the helper refuses it. Files in user-writable folders: Native\DropFile, never on the engine's main loop.
* Only the engine writes `data\events.jsonl` (other FreeEDR programs: EngineNote.Send). It is admin-only; each account's
  dashboard reads its own view `data\views\<SID>\` (also written only by the engine).
* Paths only from EdrPaths; everything FreeEDR keeps lives under the install folder.
* Installer changes outside the folder are recorded (preinstall.json / managed.json) and undone by the uninstaller;
  never lower a Windows protection setting that was stronger before FreeEDR.
* NativeAOT everywhere: no reflection-based JSON or bindings (JsonNode, code-built views); trim/AOT warnings are errors.
* `.yar` = ASCII without BOM; `.ps1` (tests) = UTF-8 with BOM, Windows PowerShell 5.1.
