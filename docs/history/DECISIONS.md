# History, review findings and the owner's decisions

Read for: understanding **why** something is built a certain way before changing it, or when a finding ID (C1, E2, W7,
Q11, A4, …) is mentioned. Not needed for routine fixes. Current open items: [STATUS.md](STATUS.md).

> **Corrections (doc audit 2026-11-02).** Some rows below describe the intent of a change more than the code. As the code
> stands: the process cache TTL is 2 minutes (F5 says 30 s); the YARA cache is keyed on path + last-write time, not SHA-256
> (F6); OSV output is read as one JSON document, not streamed (F7); Hayabusa keeps the newest 2,000 rows (F7 says 200;
> Q10 is current); inbox file names are not validated and requests are written without BOM (F4). Keep the rows as the
> historical record; the current behaviour is in the `docs\engine\` and `docs\architecture\` files.

## 1. Origin
* **C:\Wail2Ban**: a Windows port of fail2ban (glasnt, 2012) with local fixes. It ran as SYSTEM via the task
  `start wail2ban onstartup`, used WMI `Win32_NTLogEvent` for 4625 and `netsh` for bans. There was no GUI.
* **C:\LocalEDR**: a Sysmon tray watcher (`Watcher.ps1`, task `LocalEDR-TrayWatcher`) plus a daily scan
  (`UpdateAndScan.ps1`, task `LocalEDR-DailyScan`) with Hayabusa, YARA, OSV-Scanner, an abuse.ch hash feed and Velociraptor.
* **C:\EDR** (2026-10-31 to 2026-11-02): the merged EDR + Wail2Ban, task `EDR`. Renamed to **FreeEDR** and moved to
  `C:\Program Files\FreeEDR` (E17).

## 2. First review (2026-10-31)
| ID | Finding | Decision → result |
|---|---|---|
| C1 | Both folders were writable by Authenticated Users and the Codex sandbox group, yet their scripts ran as SYSTEM/elevated (privilege escalation) | **Accepted** → admin-only ACL, UAC for weakening actions |
| C2 | RDP open on a Public network with NLA off | **Declined** (a remote client needed NLA off) → documented; LAN/VPN scoping recommended |
| C3 | Wail2Ban had banned 127.0.0.1 and a Hyper-V/WSL address (36 strikes) | **Declined** auto-whitelisting private ranges ("127.0.0.1 should never RDP") → instead W7 caps private bans at 7 days |
| W1 | Self-whitelist and unban used regex/substring matching (10.0.0.1 matched 10.0.0.15) | Accepted → exact matching |
| W2 | Errors never reached the log file | Accepted → every level logged |
| W3 | Log was ~95% repeated startup lines | Accepted → one start line, auto-trim |
| W4 | Full firewall enumeration after every event | Accepted → once per minute |
| W5 | Only 4625, IPv4 | Accepted → + RdpCoreTS 140, IPv6 parsing, de-duplication |
| W6 | Broken `wail2ban_htmlgen.ps1` | Accepted → removed (replaced by the dashboard) |
| W7 | Ban escalation reached 90 days quickly, even for LAN | Accepted → private/LAN cap 7 days |
| T1 | Tray watcher task had a 72 h time limit, so it was killed after 3 days | Accepted → single SYSTEM task, no limit, watchdog |
| T2 | Daily scan skipped if the PC was off at 12:00 | Accepted → catch-up scheduling in the engine |
| T3 | No health monitoring | Accepted → heartbeat, Sysmon self-check, red shield |
| G1–G7 | Frozen tray during scans, no Wail2Ban UI, one-click "STOP all", Notepad log, no status icon, Fortnite alerts dropped, unreadable balloons | Accepted → the current tray/dashboard |
| S1 | Detect-only; Defender under-used | Accepted → ASR + Controlled folder access |
| E1 | "IEX" matched **msIEXec**, "-enc" matched "-encoding" | Fixed → image-scoped, space-delimited patterns (`Encoded PowerShell command`, `PowerShell download or in-memory execution`) |
| E2 | Any command line containing `C:\LocalEDR\` was ignored (trivial evasion) | Fixed → only FreeEDR's own scripts are ignored, identified by parent/command line pointing at the admin-only `$Root\EDR-*.ps1` (still a string match: see `AI_AGENT_PROMPT\1-*`) |
| E3 | The whole development folder was excluded (invisible) | Fixed → blanket exclusion removed; specific exclusions through right-click. The development folder is watched like any other folder |
| E4 | abuse.ch MalwareBazaar export returned HTTP 410; the HTML error page was saved as the hash list (0 hashes) | Fixed → Neo23x0 signature-base feed with threat names; download validated (≥100 hashes) before replacing |
| E5 | `ransomware.yar` contained "404: Not Found" | Fixed → real rules (backup destruction, embedded ransom note) |
| E6 | The Sigma scan never produced output; only the last 5 hits; each rule title alerted only once forever | Root cause: **Hayabusa 4.x renamed `csv-timeline` to `dfir-timeline`**; also needs its own folder as working directory. Fixed → `dfir-timeline -l -w -m high --time-offset 2d`, dedupe by rule+computer+channel+record |
| E7 | Only 7 Sysmon rules | Fixed → curated include-only config (validated on Sysmon 15.22 / schema 4.91): process, network LOLBins, drivers, LSASS access, Startup folder, registry persistence, WMI; game-safe |
| E8 | Patch check reported only a count | Fixed → one row per app with Update / Update all / Hide |
| E9 | Duplicate binaries and zips; tools never updated | Fixed → leftovers removed, version check every scan shown as "EDR tool update" |

## 3. Second review (2026-11-01 / 02)
Context: the "credentials / LSASS" alerts were analysed first. All were false positives from AI-assisted development: an
old LocalEDR rule matched the word "MiniDump" in a `grep`, and Defender/AMSI blocked test scripts that contained
credential-tool strings (Hayabusa then repeated those Defender detections as Sigma alerts). No LSASS rule was weakened, and
no Defender exclusion was added.

| ID | Finding | Decision → result |
|---|---|---|
| E10 | Sysmon kept running the old LocalEDR rules after the config was applied (stuck driver), producing 400+ unexplained alerts | Fixed → the engine compares alert rule names with `sysmonconfig.xml` and reports "restart the PC"; retired-rule alerts are hidden as reviewed |
| W8 | Successful network logins from public IPs were only visible hours later as Sigma SMB alerts (for example a phone on mobile data) | Accepted → live 4624 (type 3/10) watcher, High "Was this you?" alert in Wail2Ban |
| E11 | Claude Code's PowerShell tool raised 2 High alerts per command; an "allow everything started by claude.exe" or "allow pwsh.exe" would hide credential theft run through it | Fixed → *Allow Claude Code*: only those 2 EDR + 2 Sigma rules, claude.exe up to 3 levels up (process chain read live, PID reuse checked, stored as `ancestors`), valid Anthropic signature; generic "started by" allows also carry the parent's signature |
| E12 | Run-key noise from OneDrive / Google Drive / Razer at every sign-in; the user's OneDrive allow was version-pinned and for all rules | Fixed → versionless allows (now the trusted-app profiles) and the pinned one replaced |
| E13 | Velociraptor 0.77.3 available; its asset is now `.exe.gz`; installer never upgraded existing tools | Fixed → gzip support, pinned 0.77.3 (GitHub digest verified), safe in-place upgrade with roll-back |
| E14 | "Sysmon sensor is not working" never got its "healthy again" when a reboot fixed it | Fixed → last Sysmon health kept in `state.json` |
| E15 | Real-time allows of `pwsh.exe` (Program Files, Windows PowerShell and a user-writable Codex copy) for all rules hid every PowerShell attack | Fixed → installer removes such allows without a parent or signer (WARN line) |
| E16 | Installing meant copying a folder and starting PowerShell elevated by hand; no checks before an install | Added → `build.cmd` / `dev_build.cmd`: gates, then one Inno Setup installer `compiled\FreeEDR-Setup.exe` that runs `Install-EDR.ps1` (a standard installer package, not a program carrying hidden payloads, so antivirus scans every file); exit codes and `-NoPause` |
| E17 | Owner's decision: official name **FreeEDR**; production in `C:\Program Files\FreeEDR`, development in the repository folder, no files anywhere else | Done → `$Root` in Program Files; tray files in `user\`; downloads in `data\download`; Velociraptor datastore in `data\velociraptor`; task / tray / shortcut / mutex / installer names `FreeEDR`; build temp files and NuGet caches in `obj\`; the installer moves an install from `C:\EDR` and removes the old one after verification |
| C4 | RDP shadow firewall rule open to any address | Accepted → disabled by the installer |
| — | Sigma bug in the PowerShell tray: a confirmed rule with exactly one matching event showed an empty "Matches" column | Fixed (one PSCustomObject has no `.Count`) |
| — | Python CVEs listed are all inside pip's own bundled libraries (pip 26.2.2 is the newest) | No action possible → they clear with a future pip release, or Ignore in the CVE tab |
| — | Controlled folder access allows for explorer.exe, dllhost.exe and a user-writable development build; a real-time allow of sihost.exe for all rules | **Open** (owner's decision) → recommended: remove the CFA allows; narrow the sihost allow to one rule |

## 4. Third review: architectural hardening and UX overhaul (2026-11-02)
| ID | Finding / Area | Category | Decision → Result |
|---|---|---|---|
| F1 | `Global\FreeEDR-Engine` mutex lacked an ACL; an unprivileged process could squat it | Security & Concurrency | **Fixed** → `MutexSecurity` ACL (SYSTEM + Administrators); live-process check for abandoned/squatted mutexes |
| F2 | External tool executions interpolated command strings | Security & Boundaries | **Fixed** → argument arrays (`& $exe @args`) |
| F3 | WinForms UI thread blocked during event polling and model updates | Concurrency & UI | **Fixed** → `DoEvents()` in long loops (re-entrancy risk: `AI_AGENT_PROMPT\8-*`) |
| F4 | Inbox command processing: race conditions, unbounded size | Boundaries & IPC | **Fixed** → `.tmp` → rename, 64KB limit, 25 files per sweep |
| F5 | Process ancestor queries without caching | Resources & Concurrency | **Fixed** → `$script:ProcCache` |
| F6 | YARA scanned large files; `events-*.jsonl` accumulated | Resources & Streams | **Fixed** → YARA result cache, 50MB limit; 5 rotated event files kept |
| F7 | Hayabusa and OSV outputs loaded entirely into memory | Resources & Streams | **Fixed** → Hayabusa CSV streamed into a bounded queue |
| UX1 | All-or-nothing pause | UI/UX & Controls | **Implemented** → per-part pause/resume for 6 parts with scope descriptions and Event ID 3000 audit |
| UX2 | Inconsistent tab terminology and buttons | UI/UX & Flow | **Implemented** → 3 standard lists per section, unified actions |
| UX3 | Network login alerts needed deep navigation | UI/UX & Guidance | **Implemented** → "Was this you?" triage banner |
| UX4 | No visible audit history | Forensics | **Implemented** → Forensics & Action History with CSV export and Event ID 3000 |
| UX5 | Audit CSV export to admin-only `data\` failed | Permissions & I/O | **Fixed** → Save dialog, default Documents |
| UX6 | Triage card showed success even when UAC was dismissed | UI State | **Fixed** → success only after a verified UAC return code |
| UX7 | UAC wait blocked the UI (`WaitForExit(15000)`) | UI Responsiveness | **Fixed** → `DoEvents()` polling loop every 50 ms |
| UX8 | `&` in buttons/menus became accelerators | Microcopy | **Fixed** → `UseMnemonic = $false`, `&&` in menus |
| UX9 | Empty-state placeholders clipped / unreadable | Visuals & A11y | **Fixed** → column 0, `#646464` (5.9:1) |
| UX10 | Generic "Blocked" tab misleading for CVE/App Updates | Microcopy | **Fixed** → CVE `Detected / Updated / Ignored`, Apps `Available / Updated / Hidden` |

Also in this milestone: keyboard focus rectangles on section tabs and Overview tiles (TabStop, Enter/Space), defensive
clipboard handling with a "Details copied" toast, ASCII tokens instead of emoji in triage headers.

## 5. Fourth review: QA defects, false positives, detect-only (2026-11-02)
Owner decisions: FreeEDR only **detects and logs** in every category for now, and the apps the owner works with (AI coding
assistants, OneDrive, …) must run without alerts out of the box, switchable back at any time.

| ID | Finding | Decision → Result |
|---|---|---|
| Q1 | OSV scan wrote into `data\download`, which every install deletes: the CVE step "succeeded" with 0 results and emptied the CVE tab | **Fixed** → the scan creates the folder; a folder without a readable result fails the step and the previous CVE list is kept |
| Q2 | Engine start copied a Real-time pause into the master pause | **Fixed** → leftover migration removed |
| Q3 | `Get-CachedProcess([int]$Pid)` always threw (`$PID` is read-only), so parents above the direct parent were never checked | **Fixed** → `$ProcId` |
| Q4 | Resume of one part while the master switch was paused did nothing but reported success | **Fixed** → the tray offers to resume the master switch instead |
| Q5 | Shield stayed green while one part was paused | **Fixed** → overall status lists every paused part (tray and C# model) |
| Q6 | `inbox\` permission (W) did not allow renaming the request file | **Fixed** → (W,D); the tray deletes a failed `.tmp`, the engine removes leftovers after 2 minutes |
| Q7 | Audit CSV export wrote into the admin-only `data\` | **Fixed** → Save dialog |
| Q8 | Garbled triage button text | **Fixed** → plain text |
| Q9 | Audit details read from a non-existent `extra` object | **Fixed** → read from the event itself |
| Q10 | Sigma hits beyond the newest 200 were silently dropped | **Fixed** → 2,000 kept; more marks the step as failed |
| Q11 | Engine restart replayed failed logons (duplicate events, possible re-ban) | **Fixed** → replay only refills the counter |
| Q12 | Real-time pause did not pause blocklist enforcement | **Fixed** |
| Q13 | `Write-EngineLog` called before it was defined | **Fixed** |
| Q14 | Very large multi-row actions exceeded the command-line limit with a misleading message | **Fixed** → "select fewer items" |
| FP | Live false positives (Claude Code, ChatGPT/Codex, Antigravity, vcpkg shell, OneDrive, Office Click-to-Run, Google Drive, Razer, installer RunOnce, FreeEDR's own Run-key write) | **Trusted-app profiles**; FreeEDR's own Run-key write skipped by the engine; realtime allows gained `detail` (command-line wildcard) because short-lived launchers are often gone before their parent can be looked up. |
| D1 | Detect-only | `enforce` (default false): no process kill, quarantine, Wail2Ban/permanent bans (threshold reported as "Password guessing"), no new IPv6 RDP rules; Block verdicts become "Flag" (lists named Flagged); Defender ASR + CFA in Audit mode, their audit events listed as Low |

## 6. Fifth review: installation, other users, uninstall (2026-11-02)
Owner decision: fix all findings (every account gets the tray and can read all alerts; desktop icon for all users,
optional; uninstall without a record of the original settings removes FreeEDR's ASR rules and turns Controlled folder
access off; proxy-aware downloads instead of bundling the tools).

| ID | Finding | Result |
|---|---|---|
| A1 | ACL, Run value, shortcut and tray start used the account that approved the UAC prompt | Group-based ACL, HKLM Run, all-users shortcuts; tray started per signed-in user through a one-shot Users-group task |
| A2 | Only the installing user could read the folder or get a tray | BUILTIN\Users read; private `user\<SID>\` per account |
| A3 | An upgrade by another admin removed the previous user's write access | Fixed by A2 |
| A4 | Detect-only install lowered existing Defender protection | Never lower a setting that was stronger before the first install |
| A5 | A failed first install left changes behind | Settings > Apps entry always registered |
| A6 | `data\backup-*` grew forever | Newest 3 kept |
| A7 | Unqualified `powershell.exe` in task, Run, shortcut | Full path |
| A8 | Scripts ran elevated from the user's `%TEMP%` | Unpacked to admin-only `$Root\setup-src` |
| B1 | Not in Settings > Apps, no version | Inno uninstaller entry; `version.txt` |
| B2 | Start menu shortcut only for one account, no desktop icon | All-users Start menu + desktop |
| C1 | No uninstaller | `Uninstall-EDR.ps1` |
| C2 | Defender allows stayed after uninstall | Recorded in `preinstall.json`, restored / removed |
| C3 | RDP shadow rule stayed disabled | Re-enabled when it was on before |
| C4 | Sysmon removal optional and blind; a foreign Sysmon config overwritten unsaved | Removed only when FreeEDR installed it; otherwise saved and restored |
| C5 | Event source `wail2ban` stayed | Removed unless it existed before |
| C6 | Manual uninstall incomplete | Replaced by the uninstaller |
| D1 | No proxy support, GitHub API rate limit | Windows proxy for curl, `--ssl-revoke-best-effort`, release-page fallback |
| D2 | ARM64 accepted but broken | x64 only |
| D3 | A Sysmon under another service name made the install fail late | Pre-flight check; foreign `Sysmon64` config only replaced with permission |
| D4 | AllSigned / scripts off / Constrained Language failed obscurely | Setup and Install-EDR refuse with a clear message |
| D5 | Microsoft Entra ID accounts (S-1-12-1-…) skipped by the CVE scan | `Get-UserAccounts` includes them |
| D6 | `C:\Users` / `C:\Program Files` hard-coded in profiles and game allows | `$ProfilesRoot`, `$PF`, `$PF86` |
| D7 | Closing the installer window with X showed FAILED | Setup always passes `-NoPause` |
| D8 | Sysinternals license accepted silently | Named and linked on Setup's welcome page |

## 7. Test bundle, first runs (2026-11-02)
| ID | Finding | Status |
|---|---|---|
| T1 | Trusted apps window: "Select recommended" and "Apply" were `GetNewClosure()` handlers and could not call script functions | **Fixed** → handlers use `.Tag` / `$this` |
| T2–T7 | Sysmon rule gaps, launcher-text spoofing, noisy Sigma rule, PenTest placeholder | See §11 "Test bundle, first C# runs"; T6 open in [STATUS.md](STATUS.md) |

## 8. Milestones
* **2026-11-01**: LSASS alerts analysed (all false positives, no rule weakened); stale Sysmon rule set detection; internet
  logins ("Was this you?"), signature-tied allows, *Allow Claude Code*, Sigma allows per parent, Defender de-duplication;
  Run-key noise, pinned OneDrive allow, all-rules PowerShell allows, `scanTime` and the RDP-shadow rule cleaned up;
  Velociraptor 0.77.3; `build.cmd` / `dev_build.cmd` and the single-file installer; renamed to FreeEDR; C# tray phases 0–1.
* **2026-11-02**: architectural hardening + UX overhaul (§4); QA + detect-only + trusted apps (§5); installation review
  (§6); test bundle (§7); documentation split into `docs\` with `project_structure.txt` as the agent entry point.
* **2026-11-04**: installation verification & false positive defaults: installer probe-checks all 6 protection blades before declaring success; post-installation completion toast notification; default trusted-app profiles for vcpkg developer shell wildcard scripts, OEM motherboard boot binary (`wpbbin.exe`), and FreeEDR project build outputs (`FreeEDR-Setup*.exe`, `FreeEDR-Tray*.exe`) across all directories.
* **2026-11-06**: migration to C# 14 / .NET 10 / Avalonia, all NativeAOT, and the 20 improvement proposals (§9).

## 9. Product review: detect-only polish and the C# migration (2026-11-06)
Owner decisions: FreeEDR is **log and detect only; Wail2Ban is the only part that enforces**. "Address and resolve all 20
proposals" and "migrate the app entirely to C# 14 .NET 10 Avalonia, all NativeAOT, with a darker blue (not too dark)
theme and clear, professional buttons".

| ID | Proposal | Result |
|---|---|---|
| P1 | Remove the `enforce` mode | Done: no process kill, quarantine or block enforcement anywhere; `enforce` is dropped from the settings; verdicts only flag; Defender ASR/CFA never in block mode. Legacy quarantined files are restored when their verdict is removed |
| P2 | Make Wail2Ban consistent, with its own switch | Done: `wail2ban.block` (block / report only) in Settings and on the Network page; permanent bans re-applied whenever blocking is on; IPv6 RDP rules behind `wail2ban.blockRdpIpv6` (off) |
| P3 | Fix docs and labels about the firewall | Done: every doc rewritten for detect-only + Wail2Ban |
| P4 | Option to leave Defender untouched | Done: `defenderMode` = `audit` (default) / `untouched`; switching applies or restores Defender at once |
| P5 | Follow-up actions without blocking | Done: *Scan with Microsoft Defender* (MpCmdRun custom scan), *Look up on VirusTotal* (hash only), *Open file location* |
| P6 | Simpler dashboard | Done: Home / Activity / Network / Updates / Allowed & trusted / Settings, one details pane, filter chips |
| P7 | Smaller tray menu | Done: status, Open, Scan now, Pause detection ▸, Settings, Hide |
| P8 | Native notifications with buttons, rate limit | Done: WinRT toasts (AUMID per user), Review / Mark reviewed / Yes it was me, 3 per minute + digest |
| P9 | One notification setting | Done: critical / important / all, per account |
| P10 | First-run welcome | Done: 3 steps (what it does, trusted apps, notification level) |
| P11 | Updates in one place, not counted in the shield | Done: Updates page (CVE + apps + tools); attention counts only detection |
| P12 | Remove Gemini | Done: *Read the advisory* (NVD / OSV) instead |
| P13 | Native C# tray | Done, and the whole product: engine service, control helper, installer, tray |
| P14 | Fix T2-T4 | Done in the Sysmon template; corpus tests pass (Sysmon's acceptance verified at the next install, §11 T8) |
| P15 | Suggest allowing after 3 reviews | Done: Insights (per account) on Home and in the details pane |
| P16 | Learning week | Done: 7 days from `installedAt`, critical-only notifications, banner, wrap-up notification |
| P17 | Weekly summary | Done: Home card + weekly notification |
| P18 | Code signing | Build support done (`EDR_SIGN_THUMBPRINT` or Azure Trusted Signing); needs the owner's certificate |
| P19 | One-click tool updates | Done: `update-tool` via the elevated helper; GitHub SHA256 digest required; roll-back if the new copy does not run |
| P20 | Fix the live permission test | Done: ReadAndExecute is not write access; only write/delete/ACL rights fail |

Other changes in the migration: the scheduled task became the Windows service "FreeEDR" (restart on failure); event log
bookmarks through `EvtSubscribe`/`EvtCreateBookmark` instead of reflection; the scan runs inside the engine; firewall
rules are read from the firewall's registry store; the installer no longer adds the `FreeEDR-Setup.exe` Defender process
exclusion (a name-based exclusion any program could use) and removes it from existing installs - only the specific
Inno Setup threat-ID allow stays; AllSigned / Constrained Language PowerShell policies no longer block FreeEDR.

## 10. Pre-ship architectural audit and owner requests (2026-11-06)
Owner: "fix all" findings of the pre-ship audit, then seven requests. Details: §11.

| ID | Finding / request | Decision and result |
|---|---|---|
| S1 | Elevated helper trusted any caller's payload and `--root` | No `--root` in the helper or installer; the helper shows the decoded request in its own elevated Yes/No window (UAC only names the program) |
| S2 | Engine queue dropped events silently | 10,000-item queue with backpressure in the event-log callback; counted, alerted drops |
| S3 | Scan thread and engine loop shared `EngineState` | One re-entrant lock |
| S4 | Tray did I/O and model building on the UI thread | Worker refresh, published snapshot |
| S5 | Signer cache key could be kept after an in-place rewrite | NTFS change-journal number in the key |
| S6 | YARA parsed attacker files as SYSTEM | `Native\Sandbox` (low integrity, no privileges, Job object), no unsandboxed fallback. Hayabusa and OSV-Scanner still ran with the engine's rights (closed by A2) |
| L4 | Stale bookmark (15011) left Sysmon/Defender unwatched after a cleared log | Treated as a rejected bookmark: restart from now with "Events may have been missed" |
| R1 | Setup in the app's look, no console | FreeEDR-Installer.exe is an Avalonia window; Inno Setup shows no pages of its own |
| R2 | Ship the baseline, download only updates | **Reverses §6 ("downloads instead of bundling")**: the pinned tools and an IOC seed ship inside Setup (~100 MB); Sysmon is still downloaded because the Sysinternals license does not allow redistribution; tools already installed are never downgraded |
| R4 | Clear which part caught an alert, less clutter | Module tags, one-line rows, "Caught by", folded technical details |
| R5 | Slicker, calmer look | Smaller type and spacing, tinted ok/danger buttons, flat primary |
| R6 | Upgrade vs clean install | Setup window choice / `/Clean=1`; clean = `FactoryReset.Apply(everything)`, but the pre-install record of Windows settings stays (the uninstaller needs it) and a legacy `quarantine\` (users' files) is never deleted |
| R7 | A cleared Event Viewer must not blind FreeEDR | `EventArchive` copies the important logs to `data\archive\` in the background (90 days / 1 GB, below-normal priority, paused under 2 GB free); Security 1102 / System 104 are alerted live |
| A1 | Dashboard crash leaves no tray | `RegisterApplicationRestart`: Windows restarts it after a crash or hang |
| A2 | Hayabusa / OSV-Scanner ran as SYSTEM | Sandboxed like YARA; `data\sandbox\` (low integrity) is their only writable folder; Hayabusa rule updates stayed unsandboxed until round 2 #4 (§11, 2026-11-07) |
| A3 | File-based IPC between processes | Named pipe `\\.\pipe\FreeEDR-Engine` with token-based caller identity, answers and change notices; drop folders kept only as the offline queue |
| A4 | Engine with full SYSTEM rights | Still LocalSystem (needed for the Security log, firewall, Defender, Sysmon) but only the required privileges (`EdrPaths.EnginePrivileges`) and a service SID |
| A5 | Dashboard silent when the engine is down | Home banner with *Restart engine* / *Open engine log* |
| R3 | Review of real-PC alerts | All false positives or legitimate (agent edits of the Sysmon template, own test files, Office, a firmware WPBT driver) |

## 11. Audit log (moved from STATUS.md on 2026-11-14)
Closed findings of each audit round, newest first. Still-open items and what is not verified yet: [STATUS.md](STATUS.md).
Test counts and verification notes per round: git history of STATUS.md (before 2026-11-14).

### Application-security hygiene audit 7 (2026-11-20) - 11 items + module heartbeats, built, not installed
Owner: "address and resolve all detected issues thoroughly", and for #6 "another heartbeat to any of the blades/module ...
that will get caught if successfully got tampered with by an attacker or by accident". Tests: `AppSecAudit7Tests`,
process-corpus samples. Not changed: an administrator can still stop or remove FreeEDR (no protected-service mode); the
service DACL stays Windows' default (only SYSTEM and Administrators may stop it); allows still match a signer by its
common name (full subjects are used for Sysmon, tool updates and FreeEDR updates); the owner still has to move the update
key (STATUS H5).

| # | Finding | Fix |
|---|---|---|
| 1 | Sysmon skipped every process and registry change under `{ROOT}\`, while `inbox\` and `user\<SID>\` let accounts write and run programs: malware there was invisible | Exclusion limited to `{ROOT}\bin\`; new rule "Program started from FreeEDR's user folders" (High); no execute right in `inbox\` / `user\<SID>\` |
| 1b | `contains \AppData\Local\FortniteGame\` / `EpicGamesLauncher\` and `C:\ProgramData\Epic\` (creatable by any account) were sensor exclusions | Removed (Program Files game exclusions kept) |
| 2 | Default profile `freeedr-build` silenced every rule for any `*\FreeEDR-Setup*.exe` / `*\FreeEDR-Tray*.exe` and rundll32 network connections | Profile retired, stripped on upgrade and at engine load |
| 3 | Unencrypted update-signing key in the owner's profile | Owner step (STATUS H5); `dev_build` WARNs while it is on disk |
| 4 | Profiles trusted `*\Code.exe`, `*\git.exe`, `*\Docker Desktop.exe`, `*\smss.exe` by name, and per-user OneDrive / Teams / VS Code folders for any Microsoft-signed file | Parent signers or rooted paths; per-user `rule: *` names the executable; Git signer corrected (`Johannes Schindelin`); critical rules never hidden by `rule: *` / folder allows |
| 5 | Settings, allows and verdicts edited on disk were reloaded silently and unvalidated | HMAC seal (SYSTEM-only key), foreign edits reverted + High alert, edits while stopped alerted at start; allows re-validated on load; helper `set-config` through the engine |
| 6 | No alert when FreeEDR or Sysmon was stopped, disabled or reconfigured | Engine downtime check, Sysmon events 4/16, tamper command rule, per-module checks (`Watchdog`): sensor heartbeat file, start types, YARA / IOC / scanner hashes, scan schedule, Logon failure auditing, firewall service, Defender, network loop |
| 7 | The dashboard ran the downloaded Setup from its own writable folder | Helper verb `install-update`: admin-only staging copy, re-verified, newer versions only, `System32` working folder |
| 8 | Authenticode without revocation; Sysmon accepted any signer containing "Microsoft" | Revocation on update / install paths; exact Microsoft subject for Sysmon; Velociraptor's full subject |
| 9 | Lock files not enforced in CI | `RestoreLockedMode` on GitHub Actions (owner: commit the `packages.lock.json` files) |
| 10 | IOC feed and Sigma rules from moving branches | Updates below 80 % of the installed count refused (Medium) |
| 11 | Build path in the programs | `PathMap` + `/PDBALTPATH:%_PDB%` |

### Application-security hygiene audit 6 (2026-11-20) - 6 items + credential-leak gate, built, not installed
Owner: "address and resolve all issues ... add tests ... as gate ... credential leakages". Tests: `AppSecAudit6Tests`
(and `UiAudit4Tests` changed). No secret was found in the source, configuration, git-tracked files or the published
binaries (an ICU locale table matched a loose `sk-` pattern; the scanner now needs a real key shape).

| # | Finding | Fix |
|---|---|---|
| 1 | *Ask AI* auto-sent account, PC name, profile paths, other accounts, e-mail addresses and command lines to a third-party AI; `ExplainPrompt.Private` existed but nothing called it (owner decision 2026-11-16 "nothing hidden", reversed by the owner) | `Build` = `Private(BuildRaw(...))` with every account of the alert and its related events, e-mail addresses and machine SIDs |
| 2 | Unsigned installer and no update key: an unsigned install trusted only GitHub's own digest | Update key created (`EdrBuild --new-update-key`), public key compiled in; an unsigned release build without a key fails; the owner stores the private key as `EDR_UPDATE_KEY` (STATUS H5) |
| 3 | The release workflow installed the latest Inno Setup unpinned; NuGet had no lock files or signature policy | Inno Setup version pinned + `ISCC.exe` signer checked; `signatureValidationMode=require`, trusted nuget.org signer, `packages.lock.json` |
| 4 | `Tools.Download` (admin / SYSTEM) had no size cap | `MaxToolDownloadBytes` (400 MB), partial file deleted |
| 5 | Velociraptor's elevated console ran with a valid password until closed by hand | 2-hour limit (`--velociraptor-watch`), password revoked on close |
| 6 | Feed key in machine-scope DPAPI: any process that can read the file can decrypt it | The engine reseals it to SYSTEM's user scope (`SealFeedKey`) |
| G | No gate against credential leaks in what ships, the repository or the logs | `SecretScan` build gate on staged files; repository / source / log-line tests; `TextLog` and `TrayLog` scrub secrets |

Not changed: Authenticode signing still needs a certificate (owner: `SIGN_PFX_*` or `EDR_SIGN_*`); network addresses
are still sent to the AI (they are what the answer is about).

### Fifth architecture and security audit (2026-11-20) - 3 items, built, not installed
Owner: "Fix all three". Tests: `ArchitectureAudit5Tests`.

| # | Finding | Fix |
|---|---|---|
| 1 | The engine opened event-supplied program paths as SYSTEM with no locality check (`YaraCandidate` `File.Exists` and `SignerCache` / `FileChangeStamp` / `WinVerifyTrust` on the main loop under `Context.Gate`, `ScanFile`, the start-up check's autostarts): any account could run `\\host\Downloads\x.exe` or a WebDAV path and make the service authenticate to a server of its choice (coerced computer-account NTLM, relayable on domain PCs) or stall detection with a slow server | `Native\LocalPath.IsLocal` (local drive types only, symbolic-link targets read without following them) before every such access; the alert is still written, with `networkPath: true`, and is not scanned |
| 2 | Any account could send unlimited `scan-now` (and refused admin verbs) over the pipe or `inbox\`: each wrote a "Scan not started" event or an `engine.log` line, so a few minutes of requests rotated real alerts out of `events.jsonl` (20 MB x 6), every account's view (x 2) and the audit lines out of `engine.log` (5 MB x 2) | `RateLimit` per unelevated pipe caller (30/min) and for `inbox\` (20/10 min); one "Scan not started" event per 2 minutes with a count; `LogThrottle` for refused / invalid / rejected-file lines |
| 3 | The shared `HttpClient` passed `CredentialCache.DefaultCredentials` to any proxy, also in the SYSTEM engine (IOC feed, threat lists, RDAP): on a network where WPAD resolves, a rogue proxy got the computer account's NTLM | `Tools.ProxyCredentials`: none as SYSTEM; the user programs keep the user's own |

Not changed: a program on a network path is not scanned at all (YARA, IOC hash, signer); allows that need a signer do not
apply to it. A follow-up could copy it locally through the user's own session, which FreeEDR does not do today.

### Fourth architecture audit (2026-11-16) - 6 items, built, not installed
Owner: "address and resolve thoroughly all 6 issues". Tests: `ArchitectureAudit4Tests`.

| # | Finding | Fix |
|---|---|---|
| 1 | 49 tray buttons and menu items started tasks with `_ = Task` and nothing observed them; `Controller.Run` had no guard and no `UnobservedTaskException` handler existed, so a failed click did nothing and left no trace | `Services\TaskObserver.Observe()` (log + "That did not work" snackbar) on every one; `UnobservedTaskException` logged; the four `async void` methods became `Task` methods observed the same way; a test forbids `_ = X(` and `async void` in the tray |
| 2 | `EventSubscription.Callback` swallowed every exception and returned silently when a record could not be rendered: an event could be lost with no health signal | Per-subscription `Dropped` / `LastDropReason` (plus `UnattributedDrops`); `Engine.ReportReadDrops` raises High "Events may have been missed", `status.json` `readDropped`, `Archive.Dropped` counts them; the catch at the native boundary stays (nothing may cross into wevtapi) |
| 3 | Sync-over-async: `.GetAwaiter().GetResult()` in the scanner, the network watch and the clipboard check; `WaitForPort` blocked a pool thread with `.Wait` + `Thread.Sleep` without a token; `PowerShellRunner` read `.Result` after `WaitForExit` (a grandchild holding the pipe hangs it) | Async scanner steps and `NetWatch` loop with the stop token; `EnginePipe.SendAsync(..., ct)`; `WaitForPortAsync` with `Controller.Closing`; bounded output waits in `PowerShellRunner`, `Tools.RunCapture`, `WingetCheck`; sync wrappers only in the console programs (test) |
| 4 | The settings page parsed, size-checked, BOM-stripped and wrote backups and the audit CSV itself, and read the version file on the UI thread | `SettingsBackup.ReadAsync` / `WriteAsync` / `FeedOf` / `ForFile`, `ExportFile.WriteAsync`; version from `AppUpdater.Installed`; `Controller.ShowLogsFolder`; a test keeps file I/O and parsing out of the page |
| 5 | Bare `catch { }` / `catch (Exception) { }` in the clipboard copy, the toast's quiet button, the running-app picker and Win32 process enumeration; toast failures only went to `Trace` | Narrow catches with explicit fallbacks or a tray.log line (`TrayState.Log`); `Context.SetAside` logs a damaged file it cannot move; `ProcessKill.Tree`; a test forbids empty catch-alls and `Trace.WriteLine` in product code. Typed best-effort catches (temp-file cleanup, probing untrusted registry/file state) stay as they are |
| 6 | `EdrConfig` was a mutable class with public setters, swapped through a plain property while six engine threads read it; `Row` / `SectionModel` / `TrayModel` were mutated after construction | Immutable records (`init`), `EdrConfig.Applied` returns a new config (redacted `ToString`), `Context.UseConfig` publishes config + file time as one volatile snapshot; `ModelBuilder` builds a private draft and returns immutable models, merges use `with` (rows compare by identity) |

### Third architecture and security audit (2026-11-16) - 5 items, built, not installed
Owner: "address and resolve thoroughly all 5 issues". Tests: `ArchitectureAudit3Tests`.

| # | Finding | Fix |
|---|---|---|
| 1 | Every account may read most of the install folder (its own view, engine.log, state/status/allows/verdicts); read access is enough to open a file with a share mode that refuses writers. The engine's appends then slept 10 × 100 ms per line and `WriteAtomic` 5 × 150 ms and threw, under `Context.Gate`: one unprivileged account could cut the engine to about one event per second (event queue overflow, dropped Sysmon/Security events) and stop allows and bans from being saved | `Native\FileHandles` / `AppendFile`: the engine holds events.jsonl, views and engine.log open (EOF appends; a failed open is retried at most every 30 s, never waited for); `JsonFile.WriteAtomic` renames by handle with POSIX semantics and, under `JsonFile.GuardRoot` (the engine's install folder), keeps a DELETE + read handle on each file it wrote and its `.bak` (taken while the writing handle is still open). Other opens must then share read and delete; files already held at start raise a High health alert. FreeEDR's readers share read/write/delete (strikes reader fixed) |
| 2 | Allows that name a signer (default AI-tool profiles: `*\claude.exe`, `*\ChatGPT.exe`, `*\codex.exe`, 3 ancestors) ran WinVerifyTrust (whole-file hash) on every matching event on the main loop, never cached for files in user-writable folders: a large fake-signed program there could stall detection | `SignerCache` caches by change stamp (NTFS USN, cannot be set back) for every path; on the main loop uncached checks hash at most 256 MB per minute, the rest is verified on the maintenance worker and counts as unsigned meanwhile (the alert is shown, never hidden) |
| 3 | `Sandbox.RunOnce` read stdout with `ReadToEndAsync` and cut it only afterwards; a compromised parser could fill the SYSTEM engine's memory until the timeout (OSV: 1,200 s) | `Sandbox.ReadBounded`: chunked read up to `maxOutputChars`; over it the job is stopped and the run fails |
| 4 | A start failure 0xC0000142 under the restricting SIDs re-ran the parser without them (SYSTEM's read rights), reported only as a health alert | Fail closed (`Sandbox.Isolated`): the check is skipped, `Degraded` raises "FreeEDR's sandbox could not isolate a scanner". Depends on `Sandbox.PrepareSession` working in the service session (not verified on an install yet, STATUS) |
| 5 | `TextLog` trimmed a full log with `ReadAllLines` + `WriteAllLines` on the live file (truncation on a crash, lost lines when the helper wrote at the same time, a 5 MB rewrite per line once the last 10,000 lines exceeded the cap) | Rotation renames to `engine.old.log` / `scan.old.log`; each line is one EOF append, so the engine and the elevated helper never overwrite each other |

### QA round 10 (2026-11-16) - 2 items, built, not installed
Owner: "address and resolve thoroughly all issues/defects". Tests: `QaRound10Tests` (regressions, narrow-pattern guards,
Wail2Ban window / replay, scan slots, the updated-CVE workflow).

| # | Finding | Fix |
|---|---|---|
| Q10-1 | `PatternRules.IsSpecific` counted wildcard syntax as literal text: `C:\*.exe` (".exe" = 4 characters), `C:\*\*.exe`, `C:\[a-z]*`, detail `*[a-z][a-z][a-z]*` and ASR `C:\*.exe` passed, so one allow could hide every real-time / Sigma alert for the drive; the match-time re-check used the same test | `PatternRules.Literal` drops `*`, `?` and `[set]` classes (backtick escapes count); path segments count by their name before the extension (`StemLiteral`); the `.exe`-segment rule refuses `[`, `]` and backticks in its first 3 characters. Allows like that already on disk are ignored at match time |
| Q10-2 | `TrayState.AddHistory` wrote `time` with the current culture's calendar (th-TH 2569, fa-IR 1405, ar-SA 1448), read back as invariant: on Thai Windows an updated CVE / app stayed hidden for good, on Persian / Hijri it came back at once | Invariant culture (also `Preferences` app-failure time and `ModelDump`); `ModelBuilder.UpdatedSince` ignores a history time more than a day in the future, so entries already written in the Buddhist era stop hiding items |

### QA round 9 (2026-11-16) - 4 items, built, not installed
Owner: "address and resolve all 4 issues". Tests: `QaRound9Tests` (regressions, false-alarm guards, list-update coverage).

| # | Finding | Fix |
|---|---|---|
| Q9-1 | Clipboard: hidden / encoded PowerShell written with `/enc`, an en dash or `-win hidden` was not reported (PowerShell 5.1 runs all of them) | `Flatten` maps long dashes to `-`; `Hidden` accepts `-` / `/` and every abbreviation of `-WindowStyle` / `Hidden` |
| Q9-2 | Clipboard: "written twice in a row" fired on the first copy of any crypto address whose owner was not the foreground process (one copy moves the sequence number 2-10 steps, measured) | `Swap` reports only an observed replacement within 3 s; the counter heuristic is gone. Trade-off: a clipper that swaps before the 250 ms poll reads the original is not seen |
| Q9-3 | Clipboard: `explorer.exe https:` alternative could never match (`\b` after `:`), so ClickFix via explorer was missed | `\bexplorer(\.exe)?\s+"?https?://` outside the `\b`-wrapped group |
| Q9-4 | VPN: a gateway seen clean was never checked again while its tunnel stayed up | `NetWatch.VpnChange`: per tunnel + gateway flag state; High alert when it becomes flagged |

### Tray UI/UX audit, round 4 (2026-11-16) - 8 items + owner request, built, not installed
Owner: "address and resolve thoroughly all issues"; Ask AI must paste and send the whole story itself, after checking
that the site is ready, with nothing hidden ("if someone chose to use AI he/she hides nothing"). Tests: `UiAudit4Tests`.

| # | Finding | Fix |
|---|---|---|
| 1 | Ask AI: ticking "Add related events" rebuilt the text and undid the user's deletions | Review dialog removed; `Native\AiAutoPaste` pastes and sends the full, unredacted story after a UI Automation readiness check; clipboard fallback |
| 2 | A search hid every row and the empty text said there was nothing to see | Search-aware empty text, *Clear search and filters*, ✕ and Esc |
| 3 | Running-app picker read once, on the UI thread; arrow keys on the closed box added apps | Read off the UI thread and when the drop-down opens; added on close / Enter |
| 4 | GameInputRedistService / GameManagerService3 suggested as games | `IsGameHeuristic` leaves out services, redistributables, helpers; needs a window |
| 5 | Enter in the quiet-name box only moved focus; duplicates were silent | Enter adds; "already in the list" |
| 6 | Quiet name box and picker had no accessible names | `AutomationProperties.Name` |
| 7 | Intrusion chip said 3 while its badge said 1 | `ListTab.CountIf` = `NeedsYou`, tooltip with both numbers |
| 8 | Header showed a bare clock | "last check-in", tooltip |

Not verified live: the session was locked during the run, so the auto-paste only proved its fallback (`NotReady`, no
keystrokes). Still to check on an unlocked session: Gemini, ChatGPT, Claude and Copilot, each signed in and signed out,
in Chrome, Edge and Firefox.

### Tray UI/UX audit, round 3 (2026-11-15) - 6 items + owner request, built, not installed
Run and install notes (moved from STATUS.md 2026-11-16): Updates tab counts / opens on what waits, themed module colors, *Mark reviewed* on Home, no repeated module tags, busy-aware right-click menu, no "planned blocking mode"; right-click *Uninstall* for apps and CVE packages; winget exit codes read and explained with fix-first actions. Tests: `UiAudit2Tests`. Winget updates that cannot install in place (MSIX-only or MSI vs exe) now offer *Get it from the publisher*; a failed update run leaves *Started here*; the Security-log archive query uses EventID ranges (Windows rejects more than about 23 `or` terms, error 15001); Task Scheduler/Operational is switched on by Setup when off (`managed.json` `enabledLogs`) and off again by the uninstaller.

Owner: "address and resolve all issues thoroughly" and add a right-click *Uninstall* for apps and CVE packages that
sends the user to the right place for that app. Tests: `UiAudit2Tests`. Uninstall launches the vendor's own uninstaller
or a Windows page only after the user confirms; FreeEDR itself still removes nothing (detect-only unchanged).

| # | Finding | Fix |
|---|---|---|
| 1 | Updates opened on an empty *App updates* that said "All apps are up to date (checked with winget)" next to "Apps not checked yet", while the badge and banner counted 5 security fixes on the second, uncounted chip | Counted chips (`ListTab.Counted`), `ListPage.PreferTabWithRows`, winget-state empty text (`MainWindow.AppsEmptyText`) |
| 2 | Module tags and the *High* pill used fixed dark-theme colors: about 2:1 contrast in the light theme | Themed `Palette.Mod*` / `SevHigh`, >= 4.5:1 on every row background in both themes |
| 3 | Home offered a green *It's fine* (= mark reviewed) even for critical malware, unlabeled for screen readers | Neutral *Mark reviewed*, accessible names with the alert title (also *Ask AI*) |
| 4 | Module pages repeated their own module tag on every row, cutting titles at the minimum window size | `RowView(showTag)`: tags only in Everything |
| 5 | The list's right-click menu ignored a running elevated request (confirm, then "busy") while the buttons disabled everything | `ActionBuilder.NeedsAdmin` + `Controller.CanRun` for both |
| 6 | Every incident said "Blocking mode (planned)..." | `Plain.Outcome` states only what happened; `WouldBlockRules` removed |
| + | Owner report: Epic Online Services, PowerShell and WSL "keep coming back" after *Update now*. winget logs: `0x8A15008E` (install technology mismatch), `0x8A150014` (no package found on upgrade), `0x80073D28` (needs administrator); the tray never read winget's exit code | `WingetResult`, failures kept per account, fix-first actions (*Update as administrator*, *Install the new version* + *Uninstall*), *Update all apps* skips them |
| + | Owner report: the *Install the new version* / "installed outside winget" advice was misleading for PowerShell (`0x8A150014`: winget offers 7.7.0.0 only as MSIX, the installed copy is the exe/MSI) and Epic Online Services (`0x8A15008E`: installed MSI, offered exe in a zip). Owner: send such apps to the right place, keep the rest as usual | `WingetFix.Manual`: *Get it from the publisher* (`winget show` -> GitHub `/releases/latest`, else Homepage / Package / Publisher / Release Notes Url, https only, else a web search), offered once after the failure; other apps keep winget |
| + | Owner request: uninstall | `Edr.Core\Uninstaller` (ARP own uninstaller / Programs and Features, MSIX Settings page, Windows features, optional features, Installed apps; pip for CVE packages); [TRAY_GUI.md](../tray/TRAY_GUI.md) §1 |

### Second architecture and security audit (2026-11-15) - 5 items, built, not installed
Owner: "address and resolve all 5 issues". Tests: `ArchitectureAudit2Tests`.

| # | Finding | Fix |
|---|---|---|
| 1 | *Forensics* started `velociraptor gui`, whose console sign-in is the fixed `admin` / `password` (verified: HTTP 200 on 127.0.0.1:8889); while it ran, any program or account on the PC could run VQL on the elevated client (local privilege escalation). Was STATUS H3 (owner decision open) | New helper verb `forensics` (`Forensics`): local-only config made by `config generate --merge` (no built-in user), a new random `admin` password at every start typed through a pseudo console (`Native\ConsoleInput`; `user add` reads it only from a terminal, and a password on its command line would be readable by other processes and Sysmon), shown only in the helper's elevated window; `gui --nobrowser`, the dashboard opens the page in the user's browser. Verified end to end: `password` 401, the new password 200 |
| 2 | The sandbox token was the engine's SYSTEM token with Administrators deny-only and low integrity: low integrity stops writes, not reads, so a compromised YARA / Hayabusa / OSV parser could read every file SYSTEM may read (other accounts' files, admin-only data) | Restricting SIDs Everyone, Authenticated Users, Users, RESTRICTED (+ the ordinary account owning the scanned file or Python folder, `Sandbox.OwnerOf` / Scanner `owner`); default DACL for the child's own objects; `data\sandbox\` SYSTEM + Administrators + RESTRICTED (it held event-log copies readable by every account) |
| 3 | `RepairPermanentBans` read the verdicts, released the gate and re-added missing rules; an unban in between was undone and left a permanent rule with no verdict (never expired, not shown) | `Context.FirewallGate` / `FirewallChange` serialize ban changes; unban removes the verdict before the rule; the repair re-checks the verdict under the gate before re-adding; expiry re-checks the rule's expiry under the gate |
| 4 | `data\events.jsonl` (and `cve-current.json`, `scan-result.json`) were readable by every account, with every account's command lines, paths and sign-ins (regex secret scrubbing only). Reverses the "by design" note of the fifth review (§6 table, #4) | Master files admin-only; per-account views `data\views\<SID>\` written only by the engine (`EventViews`: administrators get all, others PC-wide events + their own); `scan-result.json` without per-account findings; Setup leaves the views out of its ACL reset |
| 5 | The dashboard's UI thread took the state lock that the refresh held while reading and parsing the event file (up to 20 MB on the first pass), and wrote `reviewed.txt` / `ignored-apps.txt` / `history.json` synchronously and non-atomically under it | `TrayState` (moved to Edr.Core): file I/O only under the refresh lock; UI changes in memory under a short lock and saved by one ordered background writer (atomic); version check so a refresh never reloads an older file over a newer local change; flushed on exit |

### Architecture and security audit (2026-11-15) - 5 items, built, not installed
| # | Finding | Fix |
|---|---|---|
| 1 | Setup's `icacls /setowner /T` and `icacls <root>\* /reset /T` follow directory junctions (verified), and every DACL propagation reaches a hard-linked file's shared security descriptor (a normal account can still hard-link a file it cannot write). A junction or hard link in `inbox\` or `user\<SID>\` turned the next install, repair or update into an ownership/ACL change of any file, e.g. another account's profile | `Native\SafeAcl`: user-writable folders get a protected DACL by handle without propagation, before the root's ACL; the rest is reset by handle, never through reparse points or hard links; no `/T`. Engine account folders and `PurgeDownloads` link-safe |
| 2 | Wail2Ban added one firewall rule per address with no cap and no IPv6 grouping (an attacker rotating through a /64 got a new ban per address); `HasBan` and every `RemoveBan` re-parsed every firewall rule, so expiry was quadratic and ran on the detection loop | IPv6 /64 grouping for public addresses, 2,000-ban cap with a report and alert, in-memory ban index |
| 3 | The engine's single loop ran netsh (≤ 30 s per call, per ban), Defender PowerShell (≤ 120 s per allow, batches of 100), Defender status and the Sysmon restart inline, so one "allow all" or a burst of bans stopped real-time detection; WAIL2BAN.md claimed netsh "can never block the main loop" | Command thread + `Context.Gate` (released around slow calls), `Background` firewall and maintenance workers, copy-on-write allow lists |
| 4 | The IOC feed was read whole into memory (`ReadAsStringAsync`, ~2 GB client limit) and split again; the set was rebuilt in place on the detection loop | Streamed, 64 MB cap, set built aside and swapped in, bounded HTTP buffers |
| 5 | Tool archives were installed with one file checked: Hayabusa's tree was copied before its exe check (left on mismatch), `yarac64.exe` was never checked and ran as full SYSTEM outside the sandbox | Pinned release-file SHA256, staged unpack, yarac64 pinned and sandboxed. Tests `ArchitectureAuditTests` |

### QA audit, round 8 (2026-11-15) - 2 items, built, not installed
| # | Finding | Fix |
|---|---|---|
| 1 | Any real-time image allow (also *Allow only this rule*, *Trust my project folder* and trusted-app profiles such as `*\FreeEDR-Setup*.exe`) hid Microsoft Defender malware detections of that program or folder, although every dialog promises Defender still checks | `Detection.DefenderExcluded` honours only Defender threat allows: by threat ID (live 1116) or, for the Sigma scan of the Defender log that has no ID, by the allow's threat name (`note`) |
| 2 | Report-only Wail2Ban raised "Password guessing from <ip>" again after every engine restart within the window (the Q11 replay guard used strikes, which report-only never records) | `Wail2Ban` keeps the time of the last reported failure per address in `state.json` (`w2bReported`, 5,000 at most, 7 days); replayed failures up to it are skipped, newer ones still count; *Unban and watch again* clears it. Tests `QaRound8Tests` |

### QA audit, round 7 (2026-11-15) - 4 items, built, not installed
| # | Finding | Fix |
|---|---|---|
| 1 | `SecretScrub` left passwords readable for PsExec `-p`, sqlcmd/osql/bcp `-P`, schtasks `/rp` / `/p` and `net use` (positional) | Tool-specific rules (prompts `*` and switches untouched) |
| 2 | `net user /add <name> <password>` hid the account name and kept the password | The `net user` rule skips leading switches before the name |
| 3 | IOC feed failures said "HTTP 0" with no reason | `Scanner.FeedFailure`: refused / DNS / no network / TLS / timed out, scrubbed |
| 4 | `tests\Run-Tests.ps1` reported only 12 named C# classes; QA rounds, hardening, settings, pipe, archive and lookup tests could fail unseen in `last-run.txt` | `Add-RemainingCSharpResults` reports every other class; tests `QaRound7Tests` |

### QA audit, round 6 (2026-11-15) - 8 items, built, not installed
| # | Finding | Fix |
|---|---|---|
| 1 | After an upgrade from a version that kept the feed key in `edr-config.json`, the old file stayed as `edr-config.json.bak` (Users-read), and Setup's `data\backup-*\config\` copies were Users-read too | `EdrConfig.ScrubBackup` after every `Save`; `EdrPaths.AdminOnlyDirs` includes `data\backup-*` |
| 2 | A ban made while report-only ("recorded, not blocked") became a permanent firewall block when blocking was turned on, silently, with its note still saying "not blocked" | `RepairPermanentBans` updates the record (`enforce`, note, Info event); the dialog and note say it up front |
| 3 | `status.archive.error` hid low-disk / write errors whenever all logs were subscribed, nothing told the user, and "log cleared" promised a full copy | `EventArchive.WriteProblem` always in the status; `Engine.ReportArchiveProblem`; `LogCleared` says the copy may be incomplete |
| 4 | A complete `.part` (download ended before the rename) asked GitHub for bytes past its end: 416 on every later try | `Download` only checks a complete `.part` |
| 5 | A failed `.sig` fetch made a good download fail verification and be deleted | `AppRelease.SignatureMissing`: kept, phase Ready, retry message |
| 6 | The interrupted-update check contacted GitHub with automatic checks off / in a dev build | `Tick` checks automatically only with `UpdateCheck` on |
| 7 | The Sigma ">2,000 hits" message pointed to the admin-only CSV as if the user could open it | message says only an administrator can open it |
| 8 | USER_GUIDE described the old visible Defender scan window | guide matches `DefenderFileScan` (background, result in the dashboard) |

### QA audit, round 5 (2026-11-14) - 4 items, built, not installed
| # | Finding | Fix |
|---|---|---|
| 1 | Setup's `icacls <root>\* /reset /T` gave `config\ioc-feed.key` the folder's `Users: read` after every install / upgrade / repair, and nothing locked it again (machine-scope DPAPI: any account could decrypt the key) | `EdrPaths.AdminOnlyFiles` (Sigma hits + feed key) re-applied by `UserFoldersAndAcl` after the reset and at every engine start |
| 2 | Editing a hidden feed address (keeping `(hidden)`) was dropped by `Apply` while the dashboard said "Settings saved" | `EdrConfig.FeedEditProblem`: field error in Settings, refused by the helper (exit 2) |
| 3 | Wail2Ban dropped every failure within 3 s of another, so a fast burst counted about one failure per 4 s | duplicates only across logs, paired one-to-one; same-record replays dropped |
| 4 | A stalled update download (no data for 60 s) was shown as "Download stopped" (the user's cancel) and the body stall was not retried | `AppRelease.Fetch` turns timeouts into `IOException` (retried, then a failure); `AppUpdater` shows "stopped" only for the user's cancel |

### Security hygiene audit (2026-11-13) - 9 items, built, not installed
| # | Finding | Fix |
|---|---|---|
| 1 | `data\archive\` (copies of the admin-only Sysmon / Security logs) inherited `Users: read` | `Native\AdminOnly` protected DACL by the installer and every engine start |
| 2 | Setup set Defender's threat 2147731250 (Trojan:Win32/Bearfoos.A!ml) to Allow for the whole PC | not added any more; `Defender.DropSetupThreatAllow` (install / upgrade) and `Defender.Restore` (uninstall) always remove it: this PC's `preinstall.json` (2026-11-05) lists it because the PowerShell version had set it already. Still active here until the new Setup runs |
| 3 | Velociraptor's datastore (keys, GUI users) would land in a Users-readable folder; its gui uses a fixed `admin` sign-in on 127.0.0.1:8889 | admin-only `data\velociraptor\`; *Forensics* confirms the console risk first. The fixed sign-in itself: closed by the second architecture audit (2026-11-15, #1): generated local-only config, a random password at every start |
| 4 | Every account reads `events.jsonl` with raw command lines (passwords, tokens) | `SecretScrub` in `EventWriter`; allows match both forms; `hayabusa_last_scan.csv` admin-only. Other accounts' (scrubbed) activity was still visible to every account by design (the tray read the file unelevated); since the second architecture audit (2026-11-15, #4) each account reads only its own view |
| 5 | Unsigned installs trusted GitHub's SHA256 alone for updates | FreeEDR update signature (`UpdateSignature`, `.sig` asset) required. **Owner step**: `EdrBuild --new-update-key`, secret `EDR_UPDATE_KEY` (until then unsigned installs send the user to the release page) |
| 6 | *Ask AI* copied raw command lines, account and up to 12 events to the clipboard unseen | `ExplainPrompt.Private` + `Dialogs.Review` preview, related events opt-in; *Copy details* scrubbed |
| 7 | release.yml: `contents: write` token in every step, actions on tags, persisted git credentials, signing certificate present during tests | SHA pins, `persist-credentials: false`, token per step, certificate deleted after the build, update signing step |
| 8 | A feed key would sit in clear text in the Users-readable `edr-config.json` | `config\ioc-feed.key` (DPAPI machine scope, admin-only); the JSON holds the `(hidden)` form |

### QA audit, round 4 (2026-11-13) - 9 items
| # | Finding | Fix |
|---|---|---|
| 1 | "Scan with Microsoft Defender" ran through `cmd.exe /k`: `&` in a file name ran another command, and any path with a space never started the scan (reproduced) | `DefenderFileScan`: MpCmdRun started directly, hidden, result reported |
| 2 | A ban of a trusted/own address, a Defender allow Defender refused, and a failed quarantine restore all answered "Done" | not carried out + reason event (`Commands.Refuse` / `NotDone`) |
| 3 | "Trust my project folder" was offered for any top-level folder (`D:\Downloads\`, USB sticks) | developer-word names, fixed drives, only allows the engine accepts |
| 4 | CVE / app updates that could not start still moved to "Started here" | history only for started commands; the rest reported |
| 5 | `ioc`/`yara`/`cve`/`wail2ban`/`defender` allows were added again on every click; removing one copy left the item hidden | de-duplicated; `unexclude` removes identical copies |
| 6 | "Unban and watch again" left a covering /24 trust in place | covering CIDR trusts removed, named in the confirmation |
| 7 | winget output in another language (or wide-character names) gave an empty Updates tab without a message | header found by position, cell widths, `LastProblem` |
| 8 | Open-doors check missed any-port rules and program rules without a port list | `Sweep.RuleOpensPort`, `LPort*` fields, UDP-only ignored |
| 9 | With the engine stopped, requests answered "Done" | `CommandResult.Queued` (helper exit 9 / inbox fallback) |

### Simpler dashboard review (2026-11-13)
Owner-approved review of the dashboard against a real-PC event sample. Done: top tabs per module (Live
Protection, Malware, Sigma, Intrusion Detection, Updates & CVE) with per-module pause, Home "Needs you now", verdicts,
plain titles, merged cross-module duplicates, incident window (summary / chain / technical / timeline / raw), Ask AI with
provider choice, start-up check (`sweep`) + open-doors check (`exposure`), first 30-day Sigma scan, trust-project-folder,
default false-positive fixes, `profilesOffered`. Bugs fixed: Updates tab empty (winget list only in memory, `+` ids
refused), CVE list never written (OSV read no installed packages; exit 128 on an empty Store-Python folder failed the
step every scan), Claude Code profile never matched (truncated exact detail; parent `-`).
A text search for log-clearing commands (`rg`) is a built-in benign case for "Event log cleared".

### Build / install / update / release audit (2026-11-08) - 13 items
| # | Finding | Fix |
|---|---|---|
| 1 | Uninstall deleted the folder (and the settings record) even when the restore failed | `.iss` runs the helper in `CurUninstallStepChanged`, deletes `{app}` only after exit 0/1; `Uninstaller` keeps `preinstall.json` / `managed.json` / Sysmon backup / `bin\` and exits 5; "FreeEDR (finish removal)" Apps entry |
| 2 | Roll-back restored only programs | backup (before `--clean`) and roll-back cover `config\`, `rules\*.yar`, `docs\`, `version.txt`, README, replaced tools |
| 3 | No update check for FreeEDR itself | `AppRelease` + `AppUpdater` + Settings card, daily background check, verified resumable download, signer rule |
| 4 | Silent downgrades | `InitializeSetup` asks / `/AllowDowngrade=1`; installer refuses without `--allow-downgrade` |
| 5 | Upgrade undid a dashboard-updated Velociraptor | `Tools.KeepInstalled` (pin match, or newer + pinned publisher); unsigned tools now follow the new pin |
| 6 | No release pipeline | `.github\workflows\release.yml`; release builds must be signed (`EDR_ALLOW_UNSIGNED=1`) |
| 7 | Clock-based, untraceable versions | tag / `EDR_VERSION` versions, UTC, `+commit` informational version, dev builds `0.yyMM.ddHH.mm` |
| 8 | Apps entry showed the failed version | `.iss` `SyncDisplayVersion` from the restored `version.txt` |
| 9 | No changelog / no agent rule | `docs\CHANGELOG.md`, rule in `project_structure.txt` + `AGENTS.md`, `Release.ChangelogGate` |
| 10 | No "What's new" | release notes from the changelog, update card notes, one notification after an upgrade |
| 11 | No installer retention | workflow keeps `FreeEDR-Setup*` assets of the five newest releases |
| 12 | Unrecorded seed | seed SHA256 + fetch time in `THIRD_PARTY_NOTICES.txt` / `build.log`; release builds fail without it |
| 13 | Fixed Apps size | `UninstallDisplaySize` removed; installer writes the measured `EstimatedSize` |

### Release audit, round 2 (2026-11-08) - 11 findings
| # | Finding | Fix |
|---|---|---|
| 1 | Release system never shipped or exercised | workflow `dry_run` input proves build, tests, upload and verification without publishing; 404 message names a private repository; still to do by the owner: commit, merge to `main`, dry run |
| 2 | A failed upgrade left no tray | `Installer.Run` restarts the trays in `finally` after any outcome once they were stopped |
| 3 | Setup killed the downloaded installer it ran from | `Sys.StopFreeEdrProcesses` skips `user\*\update\` |
| 4 | Signer compared by CN only, no certificate change path | normalized full subject (`SubjectOf`, `NormalizeSubject`), `TrustedSuccessorSubjects` |
| 5 | No recovery from an interrupted upgrade; unexpected exceptions skipped roll-back | `data\upgrade-pending.json` marker, its backup reused, tray card + reinstall offer; catch-all roll-back |
| 6 | Notes of skipped versions lost; jargon in public notes | `NotesSince` / `UserPartsBetween`; `ReleaseBody` puts the technical part in `<details>` |
| 7 | Changelog gate inactive before a tag and satisfied by one old entry | `Changelog.Problems`, `ReleasedKept`, "no code after the last changelog edit" |
| 8 | Cancelled runs left drafts; orphan changelog sections; `latest` race; unverified releases counted | cancel-safe clean-up with revert, staging branch, leftover draft removal, 60 s retry, retention marker |
| 9 | 100 MB per update, never deleted | `FreeEDR-Update.exe` without tools; purge by Setup and by the tray |
| 10 | Test gate passed on skipped suites | release fails on non-`-SkipLive` SKIPs and suites without a PASS (elevation only affects the skipped live checks) |
| 11 | Local release builds outranked official releases | untagged release builds are `0.yyMM.ddHH.mm` |

### Security audit (2026-11-02) - carried into the C# version
| Rank | Area | C# implementation |
|---|---|---|
| 1 | Own-process filter bypass | `OwnProcess.Check`: exact executable paths under the admin-only folder, elevated children only, tray child allow-list, near-miss alert |
| 2 | CVE update cross-user execution | `ActionBuilder.OwnsCve` (owner SID / admin-only path), `SafePython`, argument vectors |
| 3 | Elevated command channel wildcards | `PatternRules.IsSpecific` / `IsValidOp` / `IsValidCommand` in the helper **and** the engine; payload 64 KB, batch 100 |
| 4 | Trusted-app spoofing | exact detail match, Antigravity off by default, signer cache keyed on file identity, live checks in user-writable folders |
| 5 | Engine hot path / event loss | `EvtSubscribe` bookmarks, one process snapshot per 2 s, bounded YARA queue with `yaraSkipped`, cadence inside the drain loop, backlog/dropped/lag metrics |
| 6 | State file wipe / lost update | `JsonFile` atomic write + `.bak`, strict reads with recovery, no empty overwrite after unrecoverable damage |
| 7 | Wail2Ban quadratic tracking | per-address lists, 50k cap with eviction, 60 s housekeeping, debounced strikes file |
| 8 | Tray unbounded events / re-entrancy | `EventTail` cap 10,000 with eviction aggregates, 2 MB per tick, tick guard, non-blocking UAC requests |

### Pre-ship architectural audit (2026-11-06)
See §10 (S1-S6, L4). Its open item (Hayabusa / OSV-Scanner with the engine's rights) was closed by A2 and round 2 #4.

### Pre-ship architectural audit, round 2 (2026-11-07)
| Rank | Finding | Fix |
|---|---|---|
| 1 | Any account could stall the SYSTEM engine's main loop through `inbox\` (oplock, a file grown after the size check, locked files with sleeps), so detection and Wail2Ban stopped while the service looked alive | `CommandIntake`: one worker thread per drop folder, never the main loop; `Native\DropFile.Take` (NtCreateFile: no link followed, `FILE_COMPLETE_IF_OPLOCKED`, share read only, ≤ 64 KB read from the one handle, hard links never read, delete-on-handle before use); busy files never block new ones; stuck worker alerted; inbox requests recorded as "a local account (inbox)" |
| 2 | The helper's confirmation could hide the decisive part of a request (batch cut at 20 lines, values cut at 160 characters, field order from the payload) | `RequestSummary.Build`: the whole request or exit code 6 (refused); nothing cut; deciding fields first in a fixed order; control/bidi/zero-width characters replaced; built-in trusted apps as one line only when exactly the built-in allows; removals shown by content; settings as old → new; the helper always records its own account name |
| 3 | YARA errors, timeouts and > 50 MB files counted as clean and were cached on path + last write (timestamps can be set back) | `ScanFile` → hit / clean / not scanned; not-scanned is never cached, is shown on the alert (`yaraNotScanned`) and counted (`edr.yaraNotScanned`, hourly health alert); cache key = `Win32.FileChangeStamp` |
| 4 | Tool updates trusted GitHub's "latest" with only GitHub's own digest, then ran the new binary as admin/SYSTEM; `hayabusa update-rules` ran unsandboxed as SYSTEM | Updates only for tools with a pinned Authenticode publisher (Velociraptor: Rapid7 LLC), signature checked before the swap; unsigned tools only with a FreeEDR release; version queries in the sandbox (version resource for an elevation-only manifest); `update-rules` sandboxed on a staged copy, copied back only on success |
| 5 | Any account could hold all 16 pipe connections (unlimited subscriptions, 30 s silent connections, byte-by-byte reads) | Per-account caps (4 connections, 3 subscriptions; key = SID + elevation from the client's process token), 4 slots never used by subscriptions, 5 s first-line deadline, a talking subscriber is dropped, buffered `EnginePipe.LineReader` |
| 6 | Alerts could be lost silently (swallowed write errors; the helper and the engine both rotated `events.jsonl`) | The engine is the only writer (helper/installer send `note` via `EngineNote.Send`); failed writes counted (`eventWriteFailures`), reported every 10 minutes to engine.log, Application log event 4000 and a High alert |

| ID | Item | Status |
|---|---|---|
| L5 | 05-Live WARN "Last scan had no failed steps": in the installed build (2026.11.6.1823) the sandboxed `hayabusa dfir-timeline -l` stops at once with "[ERROR] -l, --live-analysis needs to be run as Administrator on Windows" (exit 0, no CSV), so the **Sigma event-log scan finds nothing since the first sandbox build**. Needs a fix: the engine exports the recent records of the logs to a sandbox folder (`wevtutil epl` with a time filter) and Hayabusa scans that folder (`-d`) instead of `-l`. The OSV part of that WARN is the known Store-Python item | **Fixed in the build, not installed** (2026-11-07): `Native\LogExport` copies the lookback window of every log with records into `data\sandbox\evtx\`, sandboxed Hayabusa scans it with `-d` (checked unelevated: 25 logs, 4 detections, CSV written); an `[ERROR]` line now fails the step, no CSV without an error = 0 hits |

### Audit round 2 + L5 + Settings audit (2026-11-07)
| ID | Item | Status |
|---|---|---|
| L6 | The first working Sigma scan raised "UEFI Persistence Via Wpbbin" although the built-in *wpbbin* trusted app allows it: Security-log (4688) hits name the parent `ParentProcessName`, which `SigmaProcess.FromDetails` did not read (only Sysmon's `ParentImage`), so no Sigma allow with a parent could match a Security-log hit | **Resolved**: installed 2026-11-07 (`INSTALL RESULT: SUCCESS`; `TEST RESULT: OK  pass=148 fail=0 warn=1 skip=0`, the WARN = Store-Python OSV). The alert raised before can be marked reviewed |

### QA audit, round 3 (2026-11-07) - 14 items
| Rank | Finding | Fix |
|---|---|---|
| 1 | A real-time allow (e.g. *Allow everything X starts*) also skipped the malware-hash and YARA checks, although the dialog promises they still run | `Realtime.AllowedMalwareCheck`: an allowed event is still checked; a known hash → `ioc` Critical at once, a YARA match → `yara` Critical (only-if-hit jobs, ≤ 100 in the queue); both carry `allowedBehaviour` |
| 2 | Restore defaults left Defender allows active but deleted their records (dashboard and uninstaller could no longer remove them); a failed single removal did the same | `FactoryReset.RemoveDefenderAllows` for both reset kinds, refused ones stay listed; `Commands.Unexclude` keeps a Defender allow Defender kept (Medium event, "not carried out") |
| 3 | A pipe request answered "busy" after 25 s still ran later, while the tray said "refused, nothing was changed" | Client deadline in the request (`wait`); a request not started by then is abandoned (never runs) and answered `busy`; the helper then queues it in `control\`; `failed` answers carry the engine's reason |
| 4 | The tray gave up on the elevated helper after 2 minutes (could not end it), reported failure and allowed a second helper | Waits for the real exit code (busy meanwhile), "still waiting" after 2 minutes, *Unconfirmed* after 30; exit codes 7 (unanswered) / 8 (not carried out) |
| 5 | Reset / restart could leave the engine stopped (reset threw after the stop; stop timeout ignored; start while still stopping) | Helper: stop waits 90 s, reset only when stopped, engine started again in every case (retry after a pending stop) |
| 6 | Pausing CVE scanning emptied the vulnerability list at the next scan | Skipped steps are recorded `skipped`; `Scanner.OsvListReplaced` ignores them |
| 7 | An OSV timeout / crash without output counted as "nothing found" | `OsvParser.Outcome`: only exit 0 without a report is clean |
| 8 | After a reset the open dashboard kept up to 5,000 old alerts, all unreviewed again | `EventTail` follows the file's identity; gone/replaced with no archive = history deleted → list and aggregates emptied (`WasReset`) |
| 9 | *Ban IP* removed an existing temporary block before adding the permanent one (a refused add unblocked the address) | `Firewall.MakePermanent`: `netsh set rule ... new description` in place |
| 10 | Trusting an address within ~60 s of its ban left the firewall block | `exclude wail2ban` reads `Firewall.BanRules()` instead of the last status list |
| 11 | The confirmation was a message box that cannot scroll: a long request could run off the screen | `Native\ConfirmWindow`: scrolling read-only text, always inside the work area, default/Enter/Esc/close = No; manifest: common controls 6, DPI aware |
| 12 | *Scan now* said "Scan started" when the engine ignored it (within 2 minutes) | `Scanner.StartManual` returns why; the pipe passes it; "Scan not started" event |
| 13 | Helper / installer messages could be written twice (10 s client timeout vs. 25 s server wait) | Same deadline rule; unanswered notes are not queued again |
| 14 | netsh output was read before the 30 s timeout started (a hung netsh blocked the main loop) | `Firewall.RunBounded`: background draining, real timeout, kill |

### Tray UI/UX audit, round 2 (2026-11-07) - 9 items
| Rank | Finding | Fix |
|---|---|---|
| 1 | Review counts disagreed (badge/tiles counted High+Critical, the "To review" tab every open item) | Badge, Home tiles, hero sentence and tab all use `SectionModel.Count`; `Attention` only colours red/grey (test `Overall_review_count_matches_the_open_items_of_Activity`) |
| 2 | Every elevated confirmation said "Continue" | `Controller.Send(..., yes)`: *Ban IP*, *Flag as threat*, *Confirm as threat*, *Allow*, *Trust*, *Ignore*, *Remove allow*, *Unban*, *Move back*, *Allow all*, *Trust* / *Stop trusting* |
| 3 | The Undo message hid on a timer even while hovered/focused | Countdown paused while the pointer is on the bar or focus is in it, restarted on leave |
| 4 | Closing the welcome with X brought it back at every sign-in | *Skip tour* + user close = `welcomeDone`; programmatic close is not a skip (checked live via UI Automation: X sets `welcomeDone`) |
| 5 | *Apply changes* (Trusted apps) always active | Enabled only with pending switches; tooltip shows on disabled |
| 6 | Four label sets for the Was-this-you answer | *Yes, it was me* / *No, it wasn't me* / *No - ban this IP* everywhere; hero text no longer says "on Home" |
| 7 | Trusted apps / FreeEDR tools panels centred off-grid | Left-aligned (max 1000 px) |
| 8 | List squeezed at the minimum window | Details pane 42 % of the width, 300-400 px; `--screenshot` renders `*-min.png` at 980 x 620 |
| 9 | Coverage gaps | Checked: light theme renders, minimum-size renders, welcome X live, second instance hands over to the first (dashboard shown, exit 0). Still manual: Narrator walkthrough, Windows high-contrast, 150-200 % DPI, real toasts, UAC decline paths |

### Settings audit, round 2 (2026-11-07) - 14 items
Wiring: one range table `EdrConfig.Limits` for every read and save, and the form compares with the file's exact values
(`EdrConfig.UserJson`), so the page never shows a clamped or rounded value as the active one (#1). A file changed
elsewhere while the form is dirty (reset, import, Network switch) is shown with the user's edits kept (`Form.Load`) and a
notice (#2). Reset texts say the Defender choice and each account's own choices stay (#3). Layout: save bar pinned under
the page (#4); quiet mode moved to "Just for you" as a per-account preference (`preferences.json` `quietProcesses`, no
UAC; the PC value is the starting list; backup / import carry it) (#5); ⓘ is a real button with flyout and focus ring
(#6); ban caps as presets (#7); expert fields in a collapsed *Advanced* part per section (#8); shorter labels (#9).
Dialogs one at a time, in front, scrolling (#10). Feed address with a key: masked with an eye toggle, `(hidden)` in the
helper's audit line and the scan log, backup asks (#11). Shared label column, test result under its field (#12). Theme
default *Same as Windows* for accounts that never picked one (#13). Settings reopens at its scroll position, also after a
tray restart (#14). Tests: `SettingsTests` (ranges, baseline, redaction, quiet list in backups, quiet-name rule).

### Settings audit (2026-11-07) - 20 items
Wiring: change-set saves (#1), one feed rule + *Test* (#2), IPv6 block and ban lengths only while blocking (#3, #8),
quiet names with spaces (#4), inline validation with no hidden defaults (#5). Defaults: *Restore default settings* and
per-field *Default* links (#6). Backup / import through normal requests (#7). Plain labels, ⓘ tooltips, chips + time
picker, *Look back* in words (#9-#11). Sections regrouped by importance (#12). Engine reloads settings every 5 s and
reports `settingsLoaded`; the page shows waiting / active (#13). Forensics: one Velociraptor at a time, minimized (#14).
Welcome tour: one, modal to the dashboard, returns to the page (#15). Unsaved settings: asked on tray exit, Ctrl+S / Esc
(#16). Accessibility: accessible names and help on every field, focus rings, Dark / Light / Same as Windows theme with
tested contrast (#17). Danger zone card (#18). *Open logs* menu (#19). Window reopens on an attached screen with its
normal size (#20). Tests: `SettingsTests`. Visual check: `--screenshot` renders `settings-full.png` (dark and light).

### Owner requests (2026-11-06 evening)
See §10 (R1-R7, A1-A5).

### Tray UI/UX audit (2026-11-06)
| # | Finding | Fix |
|---|---|---|
| U1 | Unsaved Settings edits wiped by the 15 s refresh | `SettingsPage.HasUnsaved`: no rebuild while dirty; Save/Discard enabled only then |
| U2 | Refresh reset focus, scroll, *Technical details*, chips | `Ui.Fingerprint`: unchanged views keep their live controls; chips updated in place; scroll kept |
| U3 | Home tiles mouse-only; 4 of 5 tiles opened Home (unknown page keys) | `LinkTile` (focus, Enter/Space, UIA button); tiles open Activity filtered to the part / Network / Updates |
| U4 | Muted text 4.16:1; reviewed rows at 55 % opacity | Muted `#95A3BD`; reviewed rows use a darker card |
| U5 | Notification level instant, rest needs Save, no warning | Copy says which is which; *Unsaved* badge on Settings; leaving Settings tells the edits wait there |
| U6 | No undo for *Mark reviewed* / *It was me* | *Undo* in the message bar |
| U7 | *Update all apps* started winget at once; "Updated" looked like success | Confirmation; tab *Started here* |
| U8 | Audit export failed silently | Error message; success names the file + *Show in folder* |
| U9 | Errors vanished after 5 s, not announced | Errors stay until *Dismiss*; live region |
| U10 | Silent no-ops (logs, Velociraptor, guide, VirusTotal, file location) | Each says why; .md without an app opens in Notepad |
| U11 | "Home > Activity" in the tool-update error | "Activity > Messages" |
| U12 | Enter confirmed danger dialogs | Enter / first focus = Cancel in danger dialogs |
| U13 | Welcome window fixed size; icon buttons without accessible names | Resizable welcome with scrolling steps; `Ui.Btn` names every button |

### Test bundle, first C# runs (2026-11-06)
2026-11-06: FreeEDR is C# 14 / .NET 10 / Avalonia, every program NativeAOT ([tray/TRAY_REWRITE_PLAN.md](../tray/TRAY_REWRITE_PLAN.md)).
The 20 improvement proposals P1-P20 are implemented ([DECISIONS.md](DECISIONS.md) §9). **Installed 2026-11-06** (dev build, unsigned): upgrade from the PowerShell version succeeded, the old scheduled
task and scripts were removed by the installer, the "FreeEDR" service runs, the tray started unelevated. The legacy
PowerShell scripts and `src\parity.ps1` (replaced by the golden model tests) were deleted on 2026-11-06 with the
owner's approval.

| ID | Item | Status |
|---|---|---|
| T2 | Sysmon rule "New user or admin group change" missed `net user <name> <password> /add` | **Resolved** (rule split: net/net1 + ` user ` + ` /add`) |
| T3 | "Encoded PowerShell command" fired on ` -e ` inside a -Command text | **Resolved** (`excludes all` -command / -c) |
| T4 | "New user or admin group change" fired on `net localgroup administrators` (listing) | **Resolved** (needs ` /add`) |
| T5 | A command line that copies Claude Code's launcher text was hidden | **Resolved** (exact match) |
| T8 | Sysmon itself has not yet loaded the T2-T4 rule changes (`contains all`, two `CommandLine` filters in one rule) | **Resolved** 2026-11-06: the installer applied the config ("Sysmon config applied") and the Sysmon blade checked on |
| L1 | 05-Live WARN: noisy certutil alerts from the old flood test (x500) | **Resolved** (aged out; not in the 2026-11-13 run) |
| L3 | Installed tray (2026.11.6.1406) crashes on the second build of Allowed & trusted > Trusted apps (control re-parented) | **Resolved** 2026-11-06 (fix installed in 2026.11.6.1520) |
| L2 | 05-Live "Folder permissions" failed when the engine consumed a `control\` command file between listing and `Get-Acl` | **Resolved** (the test skips files that disappear) |

## UI/UX round 6 (2026-11-25)
Owner decisions: open-port alerts (3389, 445, 139 and the other watched ports) and the internet sign-in alerts stay on (real
findings, not false positives). *Close port ...* blocks the port in Windows Firewall on **every** network (owner choice
over "public networks only" and "open the Windows page"), after a plain warning of what stops working and when that is a
problem; this is the second enforcement next to Wail2Ban, always started by the user, undone by *Open it again* and the
uninstaller. Ask AI: hands-free (focus the chat box itself, send long pastes that become attachments), asks for a picture
of the whole story; providers Gemini (default, free), Claude, ChatGPT, Copilot. The welcome tour no longer asks for a
notification level (always *Important*). "All Blades" is now "All". Audit findings 1-8 of round 6 fixed (`UiAudit6Tests`);
the VLC slow-first-play report: FreeEDR's scanners now run at below-normal CPU and low I/O / memory priority.

## UI/UX round 7 (2026-11-25)
Owner accepted S1 (traffic-light Home), S2 (plain part names), S3 (max 3 buttons, more under *More options*), S5 (one
danger badge), S6 (one-sentence notifications; a click opens the incident in place), S7 (one-screen welcome; only
FreeEDR's tested default trusted apps that are installed, because an app on an already infected PC may be tampered with),
S8 (simple / advanced settings), S10 (bigger default size, *Compact* option), S12 (glossary ⓘ), S13 (short tray menu), and
"Reviewed" -> "Ignored" / "Ignore". Rejected: S4 (simple-mode tabs), S9 (one update button), S11 (tab renames), S14 (weekly
report notification: confusing). Ask AI: personal paths become environment variables, public IPs are partly masked
(unique per address), process chain with full paths and PIDs.


## QA round 12 (2026-11-25)
Owner confirmed and fixed all six findings (`QaRound12Tests`): (1) quoted `net user` / `net use` passwords are hidden;
(2) `mysql` / `mysqldump` / `mariadb` `-p<password>` is hidden (case-sensitive `-p`; `-P <port>` and a bare `-p` prompt are
untouched); (3) Ask AI hides the whole name of another account's profile folder with spaces (up to 4 words, ending at a
`\`); (4) a closed-port rule that is switched off, or no longer blocks inbound, is not listed as closed, and *Close port*
replaces it (`Doors.ClosesPort`); the uninstaller still removes every FreeEDR closed-port rule by name; (5) closing Remote
Desktop (TCP + UDP) is all or nothing: a failed second rule removes the first; (6) the rule's description names
*Settings > Closed ports* (`Firewall.DoorRuleDescription`).

## UI/UX round 8 + false-positive review (2026-11-26)
Owner confirmed all 13 findings (`UiAudit8Tests`). (1) One vocabulary, owner decision: *Ignore* (one alert, comes back) /
*Trust* (permanent, every exclusion; replaces "Allow" and "Whitelist"; Defender: *Trust in Defender*) / *Flag as threat* /
*Ban IP* / *Hide* (updates), undone by *Show again* / *Untrust* / *Unflag* / *Unban*; this supersedes round 6's "Allowed
everywhere". (2) The network-loop health check waits 15 minutes and restarts its clock after sleep; it is `kind: health`,
not tamper. (3) FreeEDR's own clipboard copies (Ask AI prompt) are never
reported (`OwnClipboard`). (4) Claude Code / Codex profiles cover four more PowerShell Sigma titles and Claude Code's npm
install; a parent-less PowerShell Sigma trust is risky. (5) Claude Code's parser script is matched by its encoded-script
fingerprint (`encoded-sha256`); Sigma parent signers fall back to the current version folder (`SiblingVersionSigners`;
verified: 2.1.325 was gone, 2.1.330 present, same signer). (6) Store package folders are versionless in trusts. (7) Codex's
bundled pwsh is covered for *System File Execution Location Anomaly*. (8) Sigma alerts from a remembered VPN gateway are
Info. (9) Trust audit events keep their title. (10)/(11) No "Move to" labels; short labels and tips. (12) Owner decision:
keep reporting, no suppression: testhost Run-key (own project folder is trusted), Run key from Downloads, log cleared,
RDP open on Public, Defender CFA audit for the owner's dev app, VPN-connected info. (13) Runtime GUI checks: see STATUS.

## 12. Owner decisions 2026-11-30: Enforce, speed, noise

* **Enforce (replaces "detect-only" as a hard rule).** Running programs, Malware and Network & sign-ins each get a
  Monitor / Enforce switch next to Pause (`enforceMode`, UAC + helper confirmation like Pause). Default: every part in
  monitor only. Enforce ends the caught program and locks its file away (restorable, *Restore and trust*); network
  Enforce blocks the threat-list address outbound. Acts only on needs-you, non-pinned alerts (Act now / Check, never FYI
  or "Was this you?"). Never stopped: core Windows processes, FreeEDR, Microsoft-signed files under the Windows folder; a
  misused Windows tool (PowerShell, cmd, mshta, rundll32 ...) has only that run ended and its file is never moved. More
  than 5 actions in a minute: the part trips back to monitor with a High alert. Windows log check stays monitor only.
* **Speed.** The two Defender ASR rules that ask the cloud about program starts (prevalence/age, advanced ransomware) and
  Controlled folder access are no longer part of the default audit; they are the opt-in `deep` mode. A timed on/off test
  was not possible from an unelevated session; the choice rests on how these checks work (a cloud lookup per program
  start, a check per write into a protected folder) and on the audit events they produce.
* **Engine removed by Defender.** A machine-learning detection of the unsigned engine can quarantine it and delete the
  service. Decided: code signing (SignPath, pending owner steps), a narrow Defender exclusion of the exact engine path
  (recorded, removed on uninstall; an exception to "never lower a Windows protection setting"), and a plain explanation
  in the dashboard instead of *Restart engine*.
* **Noise.** Product defaults: the same command line already seen from a signed parent is probably fine; a
  Microsoft-signed test runner writing a Run key into a Temp test folder is Info (replaces §11 (12) "keep reporting" for
  testhost Run keys); text-search tools are never "tampering"; health hiccups need 10 minutes before an alert. Tray icon:
  red only for Act now, yellow only for "Was this you?"; no pop-up for probably-fine alerts. A specific program or
  address of one PC (an own app, an own VPN address) stays a per-PC *Trust*. "Log cleared" stays "Was this you?". Python
  security problems: one event per package.

## 13. UI/UX audit 14 (2026-12-19)

All 16 findings confirmed by the owner and fixed (tests: `UiAudit14Tests`, attack corpus also in 04-PenTest).

| ID | Title | Decision |
|---|---|---|
| 1 | Signed parent hides real attacks | Explorer, Office, browsers, mail, PDF readers, archivers and LOLBins never count as the signed maker; never-allow rules (credential theft, ransomware, tampering, Office shell, IFEO/Winlogon hijack, Defender exclusion, new admin) are never downgraded by signature, repeat count or known command line. |
| 2 | Home hides the questions (regression) | Home lists what needs you in Simple and Expert. |
| 3 | Red pop-up has no choices | Act-now and "Was this you?" pop-ups carry Trust / Block / Later. |
| 4 | Same red alert pops again | One pop-up per alert key per 24 h; repeats update it silently with a count; at most 5 pop-ups a day, the rest in one summary. |
| 5 | Later comes back red | A repeat after Later is yellow and does not pop up, unless it got more severe. |
| 6 | Buttons are not Trust/Block/Later | Trust / Block / Later on every alert, card, pop-up and review step; the exact action stays in the tooltip. |
| 7 | Later list has four names | One name: Later (tabs, pills, reasons, buttons). |
| 8 | Questions use other buttons | "Was this you?" uses the same three: Trust = it was me, Block = it was not, Later. |
| 9 | Attack tests stop too early | Every malicious corpus sample, with every program signed, must reach the user (red for High and Critical); runs in 04-PenTest. |
| 10 | Code folders are not calm | Build-noise rules from a folder with project markers are probably fine by themselves, in the tray and in Enforce; Critical and never-allow rules stay; never AppData, Temp, Downloads, ProgramData, Windows, Program Files. |
| 11 | "What happened" said three times | Two-line box (What happened, Do) under a danger pill; the step-by-step and advice sit in a closed "More about this". |
| 12 | Setup says the wrong thing | "Watches this PC and warns you. You choose what to block." Upgrade and clean-install texts in plain words. |
| 13 | Basic settings too long | Just for you = 6 rows; size, clipboard, AI provider and app auto-update move to "More for you" under Advanced settings. |
| 14 | Header speaks engineer | "Protection on/off" and "Warn only / Blocking on"; the heartbeat time moves to the tooltip (Expert keeps it). |
| 15 | Welcome is a wall of names | One count line and one pop-up line; the names are under Trusted. |
| 16 | Trusted page has no tab | In Simple, Settings stays highlighted while Trusted is open. |

## 14. UI/UX audit 15 (2026-12-19)

All 8 findings confirmed by the owner and fixed (tests: `UiAudit15Tests`, layout check in `02-Unit`). Owner rule
added with it: **text never sticks out of its frame and is never cut off**; wrap it or shorten it.

| ID | Title | Decision |
|---|---|---|
| 1 | An open port is shown as "Act now" | Setup findings (open ports) are yellow "things to check", never red and never counted as threats; real detections stay red. |
| 2 | Open-port buttons break Trust/Block/Later | Trust = keep it open (until the setup changes) / Block = limit to my network/VPN or close the port / Later; "Close port" under More options; neutral colours. |
| 3 | The numbers contradict each other | "Left for you" counts only what Home lists. |
| 4 | "Checks OK 0/1" while healthy | A scan that only hit the old-log row limit counts as OK, with a calm note. |
| 5 | Text cut off in the part cards | Part status at most 4 words and wrapping; no view trims text. |
| 6 | Home > More repeats everything | Simple: no Pause buttons, no Updates card, no second week block; Expert keeps them. |
| 7 | Engineer words on Home | "All sensors working"; "Reachable from any network, also public Wi-Fi"; "Attackers can try to get in this way". |
| 8 | Hero mixes "act now" with "learning week" | The hero says only what to do; the week card says until when only critical pop-ups appear. |
