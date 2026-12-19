# Detection: blades, the real-time pipeline, scans, allows and trusted apps

Read for: changes to `src\Edr.Engine` detection code (`Realtime`, `Scanner`, `DefenderEvents`, `NetWatch`, `ClipboardReports`, `Engine` health),
the tray's clipboard check (`Services\ClipboardWatch`, `ClipboardRules`), the network threat lists (`NetReputation`, `NetIdentity`),
`Detection` / `OwnProcess` / `Profiles` / `PatternRules` in Edr.Core, `config\sysmonconfig.template.xml`, `rules\*.yar`.
Wail2Ban is in [WAIL2BAN.md](WAIL2BAN.md); commands/verdicts in [COMMANDS_AND_IPC.md](COMMANDS_AND_IPC.md).

FreeEDR **only detects**: no blade stops, deletes or quarantines anything (Wail2Ban's firewall bans are the one exception).

## 1. Blades ("Caught by")
| Blade (GUI name) | `blade` | What it does | When | Source |
|---|---|---|---|---|
| **Real-time (Sysmon)** | `realtime` | Process starts, risky Windows tools, LSASS access, persistence (Run keys, Startup folder, Winlogon, IFEO, WMI), unsigned drivers, Defender tampering, log clearing | Instantly | Sysmon + `config\sysmonconfig.xml` |
| **Malware hash (IOC)** | `ioc` | SHA256 of the program behind a real-time alert vs. known-malware hashes | Instantly | Neo23x0 signature-base, refreshed each scan (3 tries over about 2 minutes; the default list also from its jsDelivr mirror; the previous list stays on failure, and a list older than 3 days is a module-check alert) |
| **YARA file scan** | `yara` | The program behind every real-time alert vs. credential-theft and ransomware rules | Instantly (background worker) | `rules\custom_edr.yar`, `rules\ransomware.yar` |
| **Event-log scan (Sigma)** | `sigma` | Community Sigma rules over recent event logs (high and critical) | scan times, or Scan now | Hayabusa 4.3.1 (rules updated each run) |
| **Vulnerability (CVE)** | `cve` | Python packages with a vulnerability **that has a released fix** | Each scan | OSV-Scanner 2.7.0 |
| **App updates (winget)** | `patch` | Installed apps with updates | Each scan time (in the tray) | winget |
| **Microsoft Defender** | `defender` | Defender detections, ASR / Controlled folder access blocks or (audit mode) would-have-blocked | Instantly | Defender Operational log |
| **Wail2Ban** | `wail2ban` | Password guessing and internet logins: [WAIL2BAN.md](WAIL2BAN.md) | Instantly | Security 4625 / 4624 + RDP 140 |
| **EDR health** | `system` | Heartbeat, Sysmon health and stale rule sets, scan problems, pause/resume, verdicts, tool updates | Continuous | The engine |
| **Start-up check** | `sweep` | What is already on the PC: running programs, Run/RunOnce (HKLM, 32-bit, every loaded HKU), Winlogon Shell/Userinit, IFEO debuggers, Startup folders, auto/boot services, scheduled tasks (`System32\Tasks`): IOC hash, sandboxed YARA for unsigned files outside `%SystemRoot%` (≤ 40 new files per scan, cached per change stamp), suspicious commands (`Sweep.SuspiciousCommand`), unsigned auto-starts from user folders | Each scan | `Edr.Engine\Sweep.cs` |
| **Network reputation** | `network` | Every 15 s: established TCP connections (IPv4/IPv6, owning program) and the names in the Windows DNS cache vs. offline threat lists (botnet C2, hijacked networks, malware / phishing / scam domains); every minute: VPN / IPsec tunnels (Check Point Office Mode, Cisco, Fortinet, Palo Alto, WireGuard, OpenVPN, Windows VPN ...), their gateway address and its owner / ISP (RDAP), checked against the same lists (§10) | Continuous | `Edr.Engine\NetWatch.cs`, `data\netrep\` |
| **Clipboard** | `clipboard` | Copied text: "ClickFix" / fake-CAPTCHA commands, download-and-run one-liners, hidden or encoded PowerShell, mshta/rundll32/regsvr32/certutil/bitsadmin/msiexec web tricks, crypto-wallet addresses swapped by another program (§11) | Instantly (each dashboard, background thread) | `Edr.Tray\Services\ClipboardWatch.cs`, `ClipboardRules` |
| **Open doors** | `exposure` | A watched port (RDP, SMB, WinRM, SSH, Telnet, FTP, VNC, databases) listens on a non-loopback address and an enabled inbound allow rule lets other networks reach it (remote addresses not limited to LocalSubnet/private ranges; TCP or any-protocol rules that list the port in any `LPort*` field, have no port list and no program/service, or have no port list and name the port's usual server program, `Sweep.PortPrograms`); High when the Public profile is included | Each scan | `Sweep.Exposure` (firewall registry + TCP listeners) |


The dashboard groups the blades into five tabs (`Catalog.Modules`): **Running programs** (`realtime`, `clipboard`), **Malware** (`ioc`,
`yara`, `defender`, `sweep`), **Sigma** (`sigma`), **Network & sign-ins** (`wail2ban`, `exposure`, `network`) and **Updates**
(`cve`, `patch`). Each alert has a colored **module tag** (`Catalog.Module`), a plain title (`Plain.Title`), a verdict
(`Verdicts.Of`, see [tray/TRAY_GUI.md](../tray/TRAY_GUI.md)) and, in the details pane, "Caught by <tag>".
Sweep findings are reported once per key (`state.json` `sweepSeen`, 5,000 kept); an allow of the program (realtime, rule
`*`, image only) or of its IOC hash silences them.

**Cleared logs** are also caught live, whatever tool did it: the engine watches Security 1102 and System 104 and raises
`realtime`, High, "Event log cleared" (a "Was this you?" question; reported even while paused). The Sysmon rule of the
same name catches `wevtutil cl` / `Clear-EventLog` command lines; the Sigma scan finds it again later.

**Event-log archive** (`EventArchive`, `data\archive\`): its own bookmarked subscriptions copy the logs that matter for
an investigation - all of Sysmon and Defender, Security (logons, process creation, accounts and groups, services, tasks,
audit policy, 1102), System (104, 7045, 7040, start/stop), PowerShell 4104, Task Scheduler, RDP and session logons, WMI
activity - into `data\archive\yyyy-MM-dd\<log>.xml.gz` (one event XML per line, a gzip member per batch). Clearing a
Windows log does not erase what was copied. One below-normal-priority thread writes every 5 s or 1,000 events; a full
queue (5,000) makes only the archive's own callback wait; never part of detection. Retention: 90 days and 1 GB (oldest
days first); paused below 2 GB free disk. Its bookmarks: `data\archive\bookmarks.json`; a bookmark lost to a cleared log
continues from now (engine.log says so). `status.json` `archive {logs, of, written, dropped, queued, mb, lastWrite, error}`;
`error` always carries a write problem (low disk space, write errors: batches counted in `dropped`), and the engine raises
it once as a Medium health message "The event-log archive is not keeping a full copy" (Info when it works again). A
"log cleared" alert says the copy may be incomplete while the archive has a write problem or has dropped events. Event-ID filters are
built by `EventArchive.Ids` with ranges for consecutive IDs: Windows rejects a query with more than about 23 `or` terms
(error 15001); a log that cannot be subscribed is named in engine.log and in `error` (`<key>: <reason>`), retried every
5 minutes. The Task Scheduler log is off by default in Windows; Setup switches it on (INSTALLATION.md §3, step 11).

Pause groups (`EngineState.IsPaused`): `edr` (master) pauses `realtime`, `malware`, `ioc`, `yara`, `sigma`, `cve`, and the
network check (`NetWatch`). `realtime` also pauses the clipboard check (the engine drops its reports). `malware` pauses IOC + YARA. Defender is never paused; Wail2Ban has its own pause.

## 2. Severity and display
| Severity | Examples | Notification (default level) | Counts as "to review" |
|---|---|---|---|
| Critical | malware hash, YARA match, LSASS dump/injection, shadow-copy deletion | yes (also in the learning week) | yes |
| High | encoded PowerShell, download cradles, Defender tampering, unsigned driver, internet login, Sigma high | yes | yes |
| Medium | Run-key changes, LOLBin network use, Wail2Ban bans, ASR/CFA blocks | Wail2Ban only (level "Everything": all) | yes, except Wail2Ban bans and Defender blocks |
| Low / Info | program run from Downloads, scan results, app updates, status | scan/health only | no |

Real-time severities: `Catalog.RuleSeverity` (unknown = Medium, WMI = High). Sigma (`Calm.SigmaSeverity`): `crit*` level or
"Severe" in the title = Critical; an encoded / Base64 / obfuscated PowerShell title whose program or parent is signed
(`Verdicts.TrustedMaker`) = Medium; else High. `TrustedMaker` never counts a launch surface (`Verdicts.IsLaunchSurface`:
Explorer, Office, browsers, mail, PDF readers, archivers) or a LOLBin as the signed maker, and `Verdicts.KeepsDanger`
(LSASS/credential theft, ransomware, tampering, Office started a shell, IFEO/Winlogon hijack, Defender exclusion, new
admin) is never downgraded by a signature, a repeat count or a known command line. Code folders
(`Edr.Core\ProjectFolders`: a parent folder within 8 levels has .git/.hg/.svn, a solution, a project file or a package
manifest; never AppData, Temp, Downloads, Public, ProgramData, Windows, Program Files) make `ProjectFolders.CalmRules`
(encoded PowerShell, script network, Run key, scheduled task and their Sigma twins) *probably fine*, in the tray and in
Enforce; Critical and `KeepsDanger` rules stay. Open ports (`exposure`) are setup findings: they need you but are
*Check* (yellow), never *Act now* (`Verdicts.IsSetupFinding`). A Sigma event-log scan that reaches its row limit
(`maxRows`) is not a failed step: the newest rows are checked and the note says so. Vulnerability (`cve`) events: on the CISA known-exploited list = Critical
("used in real attacks"), else High/Critical are written as Medium. A test (`SysmonRuleTests`) checks that every rule name has a severity and an explanation (`Hints.Rules`).

## 3. Real-time pipeline (`Realtime.Handle`)
Subscriptions (`Native\EventSubscription`, wevtapi `EvtSubscribe`) on Sysmon IDs 1, 3, 6, 8, 10, 11, 12, 13, 14, 19,
20, 21 (and the Security, RDP and Defender channels) push each event's XML and updated bookmark into one bounded queue
(10,000). A full queue applies **backpressure**: the event log callback waits (the events stay in the Windows log)
instead of dropping them, so no bookmark moves past an unprocessed event. Only while the engine stops or a watcher is
re-subscribed can a record be dropped; every drop is counted (`intakeDropped` in `status.json`) and reported once a
minute as a High "Events may have been missed". A record the callback cannot read (render failure, or an exception in
the callback, which must not cross back into wevtapi) is counted on its subscription (`EventSubscription.Dropped`,
`readDropped` in `status.json`) and reported the same way with `stage: read`.
The main loop drains up to 50 records per cycle and runs the exclusion reload and the heartbeat every 50 records or
2 s, so nothing is starved under a flood. It never starts a child process: commands run on the command thread, and
firewall work (bans, expiry), Defender status, the Sysmon restart, account folders and the IOC list reload run on two
bounded background workers (`Background`: firewall, maintenance; `status.json` `workers`, High "FreeEDR's <name> work is
blocked" after 3 minutes). Engine state shared between them is guarded by `Context.Gate`; allow lists are copy-on-write. Bookmarks are saved to `data\bookmarks.json` every 15 s and at
shutdown; a subscription resumes after its bookmark (`EvtSubscribeStartAfterBookmark | Strict`). A bookmark Windows
rejects falls back to "now" with a Medium "Events may have been missed" alert. A failed subscription is retried every 5 minutes.

Order per record:
1. `realtime` paused → drop. Rule name from `RuleName` (`-` = none); WMI 19/20/21 without a name = "WMI persistence"; no
   rule → drop.
2. **Own-process trust** (`OwnProcess.Check`): FreeEDR's own executables (exact path under the install folder) and
   their children - elevated ones for the engine/helper/installer, a short allow-list for the tray (Explorer, Notepad,
   winget, MpCmdRun, cmd/conhost, Windows Terminal) - are dropped. A command line that names FreeEDR's programs or old
   scripts without passing raises High "Command line imitates FreeEDR's own scripts" (once per command line).
3. Stale-rule check: a rule name not in `config\sysmonconfig.xml` → `oldRule` + health "restart the PC" (E10).
   **Parent**: for EID 1 a `ParentImage` of `-` (Sysmon did not know the parent) is looked up by `ParentProcessId` in the
   process snapshot (`parentResolved = true`). **Built-in benign** (`Detection.BuiltInBenign`, also applied by the dashboard
   to older events): "Code injected into LSASS" from `%SystemRoot%\System32\csrss.exe`; "regsvr32/rundll32 script abuse"
   that is only `rundll32 url(.dll),OpenURL|FileProtocolHandler https://…` (Windows opening a link); Run-key events with
   `EventType` Delete*; "Event log cleared" whose image is not wevtutil/PowerShell/cmd (the words only appeared in another
   program's command line, e.g. a text search). Events carry chain fields for the incident window: `pid`, `parentPid`,
   `parentCmd` (≤ 600 chars), `eventType`, `integrity`, `target`/`targetPid` (EID 6/8/10/11/12-14), `destIp`/`destPort`/
   `destHost`/`srcPort`/`protocol` (EID 3).
4. Detail text per event ID (command line, connection, driver signature, injected target, LSASS access mask, file,
   registry value, WMI). Allows (`Detection.RealtimeExcluded`, §6) → the behaviour alert is dropped, **but the program
   is still checked for malware** (QA audit 2026-11-07 round 3, finding 1; what *Allow everything X starts* promises):
   not `malware`-paused, a known-malware hash (no IOC allow) raises the `ioc` Critical alert at once, and a file YARA
   would check (step 6) goes to the YARA worker as an *only-if-hit* job (at most `Realtime.AllowedYaraShare` = 100 in
   the queue, so alerts that were not allowed keep their YARA scans); only a match is reported (`yara`, Critical), a
   clean or not-scanned result stays silent. Both alerts carry `allowedBehaviour` = the allow's id. The process chain
   is read only when an allow needs it.
5. Every rule-matched event (not only EID 1) gets its lineage: `Realtime` keeps a 15-minute process history (the 2 s
   snapshot plus every Sysmon EID 1 it sees, at most 20,000 entries, created-time checked against PID reuse). For events
   without `ParentImage` (registry, file, network, access) the parent is resolved from the event's `ProcessId`. The
   grandparent and up (at most `Catalog.MaxChain` = 8 levels) are stored as `ancestors`, their PIDs as `ancestorPids`,
   the parent's PID as `parentPid`; the dashboard shows the whole chain top to bottom.
6. Not `malware`-paused: IOC lookup (SHA256 from `Hashes`, IOC allows) → `ioc`, Critical, "Known malware: <name>". Files
   outside `%SystemRoot%` that no YARA allow covers go to the **YARA worker** (bounded queue of 200): `yara64.exe -C
   data\rules.yarc <file>`; a match turns the alert into `yara`, Critical, "YARA match: <rule>". A full queue records
   `yaraSkipped = true` instead of blocking intake. **A file YARA could not check is never treated as clean** (audit
   2026-11-07, finding 3): larger than 50 MB, unreadable (YARA's "error ..." lines), a timeout, a non-zero exit without a
   match, the file gone, or no sandbox: the alert keeps its own severity and gets `yaraNotScanned = <why>` plus a line
   "YARA could not check this file: ..." in its details; `status.json` `edr.yaraNotScanned` counts them and at most once
   an hour a Medium health alert "YARA could not check N files" is raised. Results are cached by the file's change
   stamp (`Win32.FileChangeStamp`, as for signers: a rewrite with restored timestamps gets a new key); only definite
   results (a match or a clean scan) are cached; without a stamp the file is scanned every time.
   YARA parses files any user can drop, so it runs in **`Native\Sandbox`**: a restricted copy of the engine's token
   (no privileges, Administrators deny-only) at **low integrity** (cannot write to anything labelled medium or higher),
   with **restricting SIDs** Everyone, Authenticated Users, Users and RESTRICTED plus the ordinary account that owns the
   scanned file (`Sandbox.OwnerOf`; never SYSTEM, a service or a group): every access must also be allowed to one of
   those, so a compromised parser reads only what that file's owner could read, never another account's files or
   admin-only data (second architecture audit 2026-11-15, finding 2). Its default DACL grants its own user and
   RESTRICTED, so it can use its own process objects. In the service session the engine's window station and desktop
   admit only SYSTEM, so at start the engine adds a minimal allow for RESTRICTED to them (`Sandbox.PrepareSession`, as
   Chromium's sandbox does; engine.log "Sandbox: RESTRICTED ..."); without it every program that loads user32 fails
   with 0xC0000142 (seen on the first install: no YARA rule loaded). Should a program still fail that way, it is
   **not** run again with less isolation (without the restricting SIDs it could read what SYSTEM may read; third
   architecture audit 2026-11-16, finding 4): that check is skipped and a High health alert "FreeEDR's sandbox could not
   isolate a scanner" says so (`Sandbox.Degraded`, `Sandbox.NotIsolated`). The sandboxed program's output is read in
   chunks up to its cap (1 M characters; OSV 64 M); over the cap it is stopped and the run fails ("stopped: its output
   was over ... characters"; finding 3); a YARA rule file that does not compile is logged
   with the exit code. In a Job object (one process, 1 GB, killed with the job). If the sandbox cannot start, the file is not
   scanned and engine.log says so once; YARA never runs with the engine's SYSTEM rights.
7. `EventWriter` appends to `events.jsonl` (the engine is its only writer; a failed write is counted, see
   [architecture/DATA_FILES.md](../architecture/DATA_FILES.md) §5).

**Ancestors**: parent from the event, then up to 3 levels from one process snapshot (ToolHelp + `QueryFullProcessImageName`
+ creation time, refreshed at most every 2 s); each step must have the logged path and an earlier start (PID reuse).

**Signers** (`SignerCache`): WinVerifyTrust + the embedded signer, cached per file change stamp (`Win32.FileChangeStamp`:
volume serial, file index and the file's NTFS change-journal number, which changes on every write and cannot be set back,
unlike size and timestamps), also for files under the profiles folder or temp folders; files without a stamp (no
change journal) are verified every time. WinVerifyTrust hashes the whole file, so on the main loop uncached checks may
hash at most 256 MB per minute (`SignerCache.MainLoopBudget`; third architecture audit 2026-11-16, finding 2): a file
over the budget is checked on the maintenance worker (`Warm`) and counts as unsigned until then, so an allow that needs
its signer does not apply and the alert is shown (engine.log says so at most every 10 minutes).

**Network paths are never opened** (fifth architecture audit 2026-11-20, finding 1). Program paths in events and
autostart entries are chosen by whoever starts the program: opening `\\server\share\x.exe` or a WebDAV path
(`\\host@8080\DavWWWRoot\...`) as SYSTEM makes the service sign in to that server with the computer account and can
stall the main loop. Before any signer check, change stamp, hash, owner look-up or YARA scan, `Native\LocalPath.IsLocal`
requires a drive-letter path on a fixed, removable, CD or RAM drive, without `.`/`..`; every component that is a reparse
point is checked without being followed, and a symbolic link's target must itself be local (up to 8 links; a target
that cannot be read fails). A real-time alert for such a program is still written, with `networkPath: true`; it is not
scanned (no YARA, no signer, so allows that need a signer do not apply). The start-up check skips such autostarts.

## 4. Scheduled scan (`Scanner`, a background task in the engine)
The parsers run sandboxed (`Native\Sandbox`: low integrity, no privileges, restricting SIDs as in §3, one-process Job):
Hayabusa's `dfir-timeline` (4 GB cap, reads the event-log copies and writes its CSV in the low-integrity `data\sandbox\`
- SYSTEM + Administrators + RESTRICTED only, so no account can read the copies - then moved to
`data\hayabusa_last_scan.csv`) and OSV-Scanner (2 GB cap, TEMP = `data\sandbox\`, reading a profile's Python folders
as that profile's account only). A sandbox that cannot start fails
that step (it is never run unsandboxed). Hayabusa's `update-rules` downloads from the internet, so it is sandboxed too
(audit 2026-11-07, finding 4): it runs on a fresh copy of the rules (a git checkout) in `data\sandbox\hayabusa-rules\`;
only an update with exit code 0 and at least 1,000 rules is copied into a new `bin\hayabusa\rules.new\` (inheriting the
admin-only folder's permissions, not the work folder's low-integrity label) and swapped in with one rename; otherwise
the installed rules stay and the step says why. Hayabusa exits 0 even when its download fails, so its `[ERROR]` lines
are read too (`ToolOutput.RuleUpdateFailure`; colour codes are stripped from `scan.log` by `ToolOutput.Clean`): a failed
download keeps the installed rules and says how old they are; the step counts as a problem only once the rules are older
than 30 days (`Scanner.StaleRulesDays`, state `sigmaRulesUpdated`). Known: inside the sandbox, Hayabusa's git download can
fail with "No credentials were available in the client certificate", so rules may stay at their installed version. The
tools' version checks run in the sandbox as well.

Scheduling: at each `scanTimes` slot; a slot missed while the PC was off runs 5 minutes after the engine starts. Scan now
at most every 2 minutes. A scan running over 2 hours is cancelled. Pausing `edr`/`sigma`/`cve` cancels a running scan.
Steps (result `data\scan-result.json`, log `data\scan.log`):
* **A. IOC feed**: HTTPS download streamed to disk, at most 64 MB (`Tools.MaxFeedBytes`, after decompression; a larger
  list is refused and the previous one kept); replaces the list only with HTTP 200 and ≥ 100 valid hash lines (E4). The
  engine loads at most 1,000,000 hashes (names cut at 200 characters) into a new set and swaps it in whole. A failed
  download names the reason in the scan step (HTTP code, or no connection / DNS / refused / TLS / timed out; secrets
  hidden; `Scanner.FeedFailure`), never a bare "HTTP 0".
* **B. Sigma**: `hayabusa update-rules -r <sandboxed copy>` (above). Hayabusa's live mode (`-l`) refuses to run without
  administrator rights, which the sandbox never gives (L5), so the engine first copies the records of the lookback
  window of every log file in `winevt\Logs` that holds any (`Native\LogExport`: `EvtExportLog` with a time filter; the
  Windows event log service reads the logs; ≤ 1 GB, skipped below 2 GB free) into `data\sandbox\evtx\`, then runs
  `hayabusa dfir-timeline -d data\sandbox\evtx -w -q -Q -K -C -m high --time-offset <lookback>` in Hayabusa's folder
  (E6); the copies are deleted right after (they include the Security log). An `[ERROR]` line or a non-zero exit fails
  the step; no CSV without an error means no hits. The CSV is streamed; the newest 2,000 rows are kept (Q10), more marks
  the step failed.
* **A2. Start-up check** (`Sweep.Run`, skipped while `malware` is paused): see the `sweep` / `exposure` rows in §1; the
  findings go into `scan-result.json` `sweep` and become events in `Scanner.Complete`.
* **First deep Sigma scan**: until a Sigma step succeeded once (`state.json` `deepSigmaDone`) the lookback is
  `Scanner.DeepLookback` (30d) instead of `sigmaLookback`, so traces from before FreeEDR are found. A hit whose event time
  is before `installedAt` is history: recorded as Info with `beforeInstall`, never a *Was this you?* question, verdict
  FYI "before FreeEDR was installed" (`ModelBuilder.BeforeInstall`; older events are recognised when shown from
  `status.json` `installedAt`).
* **C. CVE**: `osv-scanner scan source -r <dir> --x-plugins python/wheelegg --format json` (the default plugins read only
  lock files, never installed packages) for every account's `AppData\Local\Programs\Python` and
  Store Python packages; one row per vulnerability group with a released fix newer than the installed version, with
  `owner` (SID), `python` and `fixPackage` (pip for libraries vendored in `pip\_vendor`). A folder with no readable
  result fails the step and the CVE list keeps its previous content (Q1): only exit code 0 without a report means
  "nothing found"; a timeout, a cancelled run, a sandbox that did not start or any other exit code without a report is
  a failed folder (`OsvParser.Outcome`, QA round 3, finding 7); exit 128 with "No package sources found" (an empty Python
  folder) is "nothing found", not a failure. A paused step is recorded `skipped` and never replaces
  the list either (finding 6).
* **D. Tool versions**: GitHub `releases/latest` for the four tools → "EDR tool update" Info events once per new version
  (`kind = tool`, `tool` = name): the Updates page offers a one-click update ([COMMANDS_AND_IPC.md](COMMANDS_AND_IPC.md) `update-tool`).

`Scanner.Complete` (engine thread): a result older than the scan start is ignored; one alert per detected event (key
title|computer|channel|recordId, 20,000 kept, E6); Hayabusa's "(Sysmon Alert)" repeats are dropped; Hayabusa's
"Antivirus - …" / "Defender Alert" findings become `defender` events once (de-duplicated against live Defender events,
key threat|minute); Sigma allows; `cve-current.json` rewritten only when the OSV step ran and succeeded
(`Scanner.OsvListReplaced`: not `skipped`); CVE events once per id. Scan now: `Scanner.StartManual` returns whether a
scan runs and why not (detection paused, or a manual scan started less than 2 minutes ago), as an Info event
"Scan not started" and as the pipe answer the dashboard shows.

## 5. Defender and health
* Defender events: 1116 (malware; Severe → Critical, High → High, else Medium), 1121 (ASR blocked), 1123 (CFA blocked),
  1122 / 1124 (audit mode: would have blocked, Low, never notified). Only Defender threat allows hide a detection
  (`Detection.DefenderExcluded`: the threat ID, or the threat name for the Sigma scan of the Defender log). The Sigma scan of the Defender log reads the
  threat ID from the details (`Defender.ThreatIdFrom`: "Threat ID:" or the FWLink's `threatid=`), so *Trust in Defender*
  works for those alerts too; without an ID the button is not offered (*Open Windows Security* instead). Restore and
  delete events (1009, 1011, 1012, 1013: `Defender.NotDetectionEvents`) are not turned into "Defender detected malware".
  A detection of one of FreeEDR's four programs in `bin\` or Setup's temporary `setup-src\bin\` (`Defender.IsOwnProgram`
  through `OwnProcess.IsOwnExe`) is `kind: own`, Medium, titled "Defender flagged FreeEDR's own program" (a
  machine-learning false alarm on new, unsigned programs; Setup excludes the four program files) and never offers a
  threat-name allow; older alerts about those files are recognised when shown (`Defender.IsOwnAlert`: badge *Check*, own
  explanation, Defender-specific goal from `Plain.Goal`); real-time allows,
  trusted folders and trusted-app profiles never hide Defender detections (QA round 8). The two always-audit ASR rules (`01443614-…`, `d1e49aac-…`) are not listed.
* Defender status every 10 minutes (`Defender.Status`, Windows PowerShell's `Get-MpComputerStatus`/`Get-MpPreference`).
* `status.json` health: `backlog` (queue + YARA queue), `dropped` (YARA skipped), `intakeDropped` (records the intake
  queue lost, see §3), `readDropped` (records a watcher could not read, see §3), `lagSeconds`. The tray shows lag ≥ 5 s;
  ≥ 30 s marks protection as having a problem.
* Sysmon health every minute: service `Sysmon64` (restarted at most every 5 minutes), driver `SysmonDrv`, readable log,
  stale rule set within the last hour. Changes raise "Sysmon sensor is not working" (High) / "healthy again"; the last
  state is kept in `state.json` (E14). A Sysmon service the engine had to start again is reported (Medium).
* **Tamper evidence** (application-security audit 7). Sysmon event 4 "Stopped" (not during Setup's planned stop) is a
  High alert at once; Sysmon event 16 (rules applied) is compared with the SHA256 of `config\sysmonconfig.xml` and any
  other rule set is High "Sysmon's rules were replaced".
* **Module checks** (`Edr.Engine\Watchdog`, `ModuleHealth`; every minute, slow reads every 10 minutes on the maintenance
  worker): engine service start type (Automatic); Running programs: the heartbeat file the engine writes to
  `data\heartbeat\` every 5 minutes must come back as a Sysmon FileCreate within 4 minutes, Sysmon64 Automatic, SysmonDrv
  boot/system/automatic; Anti-Malware: YARA rules loaded, YARA worker alive, malware hash list not empty, the pinned
  scanner programs unchanged (SHA256 of the pin, or Velociraptor signed by its publisher); scans: a scan finished in the
  last 26 h; Network & sign-ins: Security log watched, audit policy "Logon" failure on (`Native\AuditPolicy`), Windows
  Firewall service running when bans block; Defender: real-time protection on, definitions at most 7 days old; network
  check loop ran in the last 15 minutes, counted from the later of its last run and the moment the PC woke up (a gap of
  more than 2 minutes between two checks = the PC slept or the clock jumped: `Watchdog.AwakeSince` / `NetworkLoopOk`).
  Paused parts are not checked. A check that fails raises one `kind: tamper` event (High or Medium; High also
  Application event 4002) and an Info event when it passes again; a check that is not a sign of tampering
  (`ModuleProbe.Tamper = false`: the network check loop) raises `kind: health` with a calm "FreeEDR keeps trying" text; the state survives restarts
  (`state.json moduleHealth`), `status.json modules` lists each part and Home shows failing parts. The dashboard flags app
  updates (winget) not checked for 3 days.
* **Engine downtime** (`EngineGap`): `state.json lastAlive` (every minute) and `lastStop` (`shutdown` / `stop`, empty =
  crashed). At start, a stop that the helper or Setup did not announce (`data\planned-stop.json`) is High "FreeEDR's
  engine was stopped" with the time it was off; a crash or power cut that left a gap is Medium.
* **Settings integrity** (`SettingsSeal`, `SettingsGuard`): `edr-config.json`, `exclusions.json` and `blocklist.json` are
  sealed with HMAC-SHA256 (key `config\integrity.key`, DPAPI sealed to SYSTEM; tags in admin-only `data\integrity.json`).
  The engine reseals what it writes; a change by any other program is put back and alerted (High, with the changed keys
  or added allows); a change made while the engine was stopped is alerted at start, unless Setup, restore-defaults or
  the helper left `data\settings-accept.json` (then an Info audit event). The helper's `set-config` goes through the
  engine when it runs.

## 6. Allows (`config\exclusions.json`)
Lists `realtimePath, realtime, ioc, yara, sigma, wail2ban, cve, defender, network`, each an array of `{id, added, ...}`.
Every allow on disk is checked again when the engine loads it (`ExclusionStore.Clean`, `SettingsSeal.InvalidAllow`): one
that fails `PatternRules`, a `realtimePath` folder that is not specific, or an entry of a retired profile is removed
with a Medium event. `Catalog.NeverAllowedByWildcard` rules (credential theft, LSASS, backup deletion, log clearing,
Defender and FreeEDR tampering, programs in FreeEDR's folders) are never hidden by `rule: *` or `realtimePath`; only an
allow naming that rule hides them.
* `realtime`: `{rule ('*' or a name), image, parent, chain, signer, parentSigner, ancestors (1-3), detail, match ('exact',
  'sha256' = SHA256 of the trimmed UTF-8 command line as 64 hex digits, or empty = wildcard), raw, profile}`. At least one of image/parent/signer/detail; patterns must pass `PatternRules.IsSpecific`
  (no match-all; image/parent need a 3+ character `.exe` segment or a rooted folder that is not a drive root; parent `*`
  only with a safe parentSigner; detail ≥ 3 literal characters). A rooted folder needs a named segment: the generic
  folders in `PatternRules.GenericFolders` (Users, Windows, System32, Program Files, ProgramData, AppData, Local, Temp,
  Downloads, Desktop, Documents, ...) and the user name right under `Users` do not count, so `C:\Users\*`,
  `C:\Users\bob\*`, `C:\Users\*\Downloads\*` and `C:\Windows\System32\*` are refused, while `C:\Program Files\Razer\*`
  or `C:\Users\me\source\repos\*` pass (QA round 11; the same rule applies to ASR paths). Only literal text counts (`PatternRules.Literal`): `*`,
  `?` and `[set]` classes do not, and a path segment counts by its name before the extension, so `C:\*.exe`,
  `C:\[a-z]*` or detail `*[a-z][a-z][a-z]*` are refused, and an allow like that already on disk is ignored (QA round 10). `Microsoft Windows` / `Microsoft Windows Publisher` /
  `Microsoft Corporation` are refused as parentSigner, and as signer unless an image narrows it. The engine re-checks
  specificity at match time ("never a blanket ignore everything").
  `chain` (UI/UX round 5) = the exact programs above the parent, `|`-joined, nearest first, at most
  `PatternRules.MaxChain` = 6 specific patterns, only with a parent (`PatternRules.IsValidChain`); it matches only when
  the event's ancestors start with exactly these (`Detection.ChainMatches`). The dashboard's default **Allow this exact
  chain** = rule + image + parent (`ancestors` 1) + chain, each path versionless (`PatternRules.VersionlessPattern`).
  Broader allows (all rules of a program, everything a program or the app at the top of the chain starts, a publisher,
  a project folder, a Sigma rule for every program) are still possible after a risk dialog (`ActionBuilder.IsBroad`).
  `AllowRisk.Of` marks user allows (not trusted-app profiles) as risky: a Windows tool (`AllowRisk.WindowsTools`) for
  every rule with no parent / chain / command line, everything a Windows tool starts without a parent signer, an
  unsigned program outside Program Files / Windows for every rule, a Sigma rule with no program.
* `realtimePath`: legacy `{prefix}` (old game/EDR folders removed by the installer; nothing adds new ones). A prefix
  matches only on a folder boundary (`PatternRules.UnderFolder`): `C:\Tools` covers `C:\Tools\a.exe`, not `C:\ToolsEvil\`.
* `sigma`: `{title ('*' or a title), parent, parentSigner, image, detail, match, profile}` (the dashboard's default
  *Ignore this rule for this program* = title + image + parent); `image` matches the finding's
  process, `detail` its `Cmdline` (same match modes as realtime); `*` needs a specific parent, image or detail.
  *Trust my project folder* (`ActionBuilder.TrustFolderOps`) adds realtime image + parent and Sigma image + parent allows
  `<folder>\*` for a project folder outside Windows/Program Files/ProgramData/Temp (`ActionBuilder.DevFolderOf`): a
  top-level folder of a local fixed drive, or a profile's first-level folder, whose name contains a developer word
  (source, repos, projects, dev, development, code, git, src, workspace, ...: `IsDevFolderName`, split on `_ - .` and
  camelCase), and only when the engine would accept the four allows. `D:\Downloads\`, `D:\Games\` or a USB stick are
  never offered (QA round 4, finding 3).
* `ioc`: `{sha256, image}` · `yara`: `{image, raw}` · `cve`: `{cve, package}` · `wail2ban`: `{cidr, note}` (an address, or a network of at least /8 (IPv4) or /16 (IPv6)).
* `network`: `{cidr, note}` or `{domain, note}` (exactly one; a public address or range of at least /8 (IPv4) or /16 (IPv6),
  or a domain with at least two labels, lower case; a domain also covers its sub-domains). Hides `network` alerts (also a
  listed VPN gateway). *Trust ...* on a network alert adds it.
* Clipboard allows are `realtime` allows whose `rule` is exactly a clipboard rule name (`ClipboardRules.RuleNames`) and whose
  `image` is the program that put the text there (never `*`: a real-time "all rules" allow does not hide clipboard alerts).
* `defender`: `{kind (cfa | threat | asr), path, note}`, applied with `Add-MpPreference` (CFA paths rooted, no
  wildcards; threat IDs numeric) and removed with `Remove-MpPreference`.
* Wildcards follow PowerShell's `-like` (case-insensitive, `* ? [ ]`, backtick escape; `Ps.Like`).
* **Never allow `pwsh.exe` / `powershell.exe` itself for all rules**; the installer removes such allows (E15).
* Tray helpers: *Trust all X starts* and *Trust X for this rule* use `PatternRules.VersionlessPattern` (version/hash
  folders → `*`; a Microsoft Store package folder `Name_1.2.3.4_x64__publisher` → `Name_*_x64__publisher`, with a
  version inside the name also `*`) and the parent's signature when it has one.
* `match`: empty (wildcards), `exact`, `sha256` (of the whole command line) or `encoded-sha256` (of the
  `-EncodedCommand` / `-enc` argument only, so the same script matches whatever PowerShell path or switches start it).
* **Risky trusts** (`AllowRisk`): besides a Windows tool or unsigned program for every rule and a Sigma rule for every
  program, a Sigma trust of a Windows tool (PowerShell, cmd, ...) with no parent and no detail is risky; the tray asks
  first (`ActionBuilder.IsBroad`).
* Audit events of trusts (`ExclusionStore.Add` / `Remove`): title `Trusted: <fields> (<list>)` / `Untrusted: ...`; the
  entry's fields are copied into the event, but a field that is also an event field (`title`, `detail`, `time`, ...)
  is renamed `entryTitle`, `entryDetail`, ... so it never replaces the event's own title.

## 7. Trusted-app profiles (`Profiles` in Edr.Core)
One profile = a set of allows stored with `profile = <id>`, switched on or off as a whole. The installer switches on
every default profile whose app is found **once** (`allowProfilesInitialized`); on upgrades it switches on a default
profile only if it was never offered before (`edr-config.json` `profilesOffered`, `Profiles.NewDefaults`; the first
upgrade with this list treats every profile except `Profiles.LegacyReAdded` as offered), so a profile the user switched
off stays off. `Profiles.RefreshedOnUpgrade` (claude-code, openai-codex, powershell-store, vcpkg, antigravity, edge, wpbbin, keypulse, freesnip, onedrive, teams, vscode,
git, docker, chrome, razer, office, google-drive, dotnet-sdk) are rewritten when on. Out-of-the-box updater entries: `edge`
trusts Edge's own `MicrosoftEdgeAutoLaunch_*` Run value only when it points to the signed msedge.exe that wrote it,
`office` the `Microsoft\Office\*` tasks schtasks creates for Office's `Integrator.exe`, `google-drive` the
`GoogleDriveFS` Run value Google's updater (`%SystemRoot%\SystemTemp\GoogleUpdater_*\setup.exe`, admin-only) points into
Program Files. No entry trusts a program by its name alone: a `*\name.exe` image or parent needs
a signer, a detail or a rooted path, and a per-user `rule: *` with a Microsoft signer names the executable
(`AppSecAudit7Tests`). `Profiles.Retired` (`freeedr-build`: trusted any `FreeEDR-Setup*` / `FreeEDR-Tray*` name and
rundll32 connections) is removed by Setup and by the engine. Claude Code's
encoded syntax check is allowed by the SHA256 of its exact command line (`Profiles.ClaudeParserSha256`) and by the SHA256
of its encoded script (`Profiles.ClaudeParserScriptSha256`, `match = encoded-sha256`: any PowerShell path or switches),
whatever started it. Claude Code and ChatGPT / Codex cover seven PowerShell Sigma titles under their signed `claude.exe` /
`ChatGPT.exe` / `codex.exe` (also Claude Code installed with npm); ChatGPT / Codex also covers *System File Execution
Location Anomaly* for the PowerShell bundled in its Store package (`Profiles.CodexPwsh`, publisher ID pinned). The Sigma
scan checks a parent signer with `SiblingVersionSigners`: when the logged program is gone (an app updated and removed its
old version folder), it uses the signer of the current version in the same layout (`VersionlessPattern`), only if every
such sibling (at most 5) has the same signer. The table of profiles is in
[user/USER_GUIDE.md](../user/USER_GUIDE.md) §3. `dotnet-sdk` (UI audit 11) trusts only Microsoft-signed MSBuild in `Program Files\dotnet\sdk` and Visual Studio for the
LOLBin-network rule and *Silenttrinity Stager Msbuild Activity*, and the Microsoft-signed .NET SDK / PowerShell installers'
`RunOnce` entry. Claude Code also matches its newer launcher line (with the `$ErrorView` prefix) exactly. Paths come from `EdrPaths.ProfilesRoot` / Program Files (a test checks no
account name appears). Claude Code's launcher lines use exact matching (`match = 'exact'`) so a command line that only
contains the marker still alerts (T5). Commands a profile allowed live through its parent or signer rule are remembered
(`ProvenCommands`, SHA256 of the command line, 5,000 kept in `state.json provenCommands`); the Sigma scan does not report
them again for a title that profile covers (Claude Code's encoded commands change with every version, so one fixed
fingerprint cannot cover them). `Profiles.FindFor` offers "Trust the app" on an alert a profile that is off would hide.

## 8. Sysmon config and games (`config\sysmonconfig.template.xml`)
* Include-only rules, named (the name is the alert title), an explicit "Off" group for high-volume event types; validated
  on Sysmon 15.22 / schema 4.91. Conditions used: `is`, `contains (any|all)`, `begin with`, `end with`, `excludes all`.
* `BuiltInExclusions`: Epic Games, Easy Anti-Cheat and BattlEye under Program Files (admin-only folders) and FreeEDR's own
  `{ROOT}\bin\` (admin-only). Never a folder an account can write: no `{ROOT}\` as a whole (its `user\`, `inbox\` and
  `data\` folders are watched by "Program started from FreeEDR's user folders"), no `contains \AppData\...` and no
  `C:\ProgramData\<name>\` that any account could create (application-security audit 7). `{ROOT}` is replaced at install.
* Tamper rules: "FreeEDR or Sysmon tampering" (service stop / config / delete / sdset of FreeEDR, Sysmon64, SysmonDrv,
  `Sysmon64 -u` / `-c`, `fltmc unload SysmonDrv`, audit policy `/failure:disable`) and the FileCreate heartbeat rule
  "FreeEDR sensor heartbeat" (`{ROOT}\data\heartbeat\`, never an alert; §5).
* Sysmon 15.22 condition limits: [POWERSHELL_PITFALLS](../reference/POWERSHELL_PITFALLS.md) §Windows tools (a test checks it).
* "New user or admin group change": `net`/`net1` with ` user ` **and** ` /add`, or ` localgroup ` **and** ` /add`, or
  `Add-LocalGroupMember` / `New-LocalUser` (T2, T4). "Encoded PowerShell command": an encoded flag and **no**
  ` -command ` / ` -c ` (an encoded command cannot be combined with -Command; T3).
* `.yar` encoding: [POWERSHELL_PITFALLS](../reference/POWERSHELL_PITFALLS.md) §Encoding; credential-tool strings stay hex-encoded (AMSI).

* "Event log cleared" needs the image to be wevtutil, PowerShell or cmd **and** a clearing command line, so a text search
  that mentions `Clear-EventLog` is not an alert (corpus entry "code search that mentions log-clearing words").

## 9. Known detection gaps
Network check: UDP flows, short connections that open and close between two 15 s checks, and which program looked up a
DNS name are not seen (Sysmon DNS logging stays off); a VPN gateway reached only over UDP without a host route (some
WireGuard set-ups) is not named. Clipboard check: text only (not files or images), and a clipper that swaps an address
faster than 250 ms and only once is found only when it is not the window in front.
The start-up check does not read permanent WMI subscriptions (the live Sysmon WMI rules do), local group membership or
browser extensions.

Not covered at all (2026-11-15; proposals in [STATUS.md](../history/STATUS.md) "Coverage proposals"):
* **Windows security settings**: no check of firewall profiles on/off, account lockout and password policy, UAC, SMBv1,
  Remote Desktop NLA, Guest / blank-password / extra administrator accounts, LSA protection (RunAsPPL), Credential
  Guard, BitLocker, Secure Boot, the audit policy, AutoRun, LLMNR/NetBIOS, WDigest, PowerShell v2.
* **Open doors** (`Sweep.WatchedPorts` = `Doors.Watched`): app-container rules (`PFN` / `AppPkgId`) never count as opening
  a port; an enabled inbound Block rule without app / service / remote scope (for example FreeEDR's own
  `FreeEDR closed door: TCP <port>` from *Close port*) removes its profiles, so a closed port is no longer reported. TCP only, 12 ports (3389, 445, 139, 5985, 5986, 22, 23, 21, 5900, 3306, 1433,
  5432). Not watched: web (80, 443, 8080, 8443), mail (25, 110, 143, 465, 587, 993, 995), SNMP 161 (UDP), RDP on another
  port, other remote-control tools (TeamViewer, AnyDesk), NoSQL / cache servers (MongoDB 27017, Redis 6379,
  Elasticsearch 9200, Memcached 11211), UPnP/SSDP 1900. Only allow rules are read: a listening port on a profile whose
  firewall is **off** is not reported.
* **Patching**: winget app updates and Python packages (OSV) only; Windows' own updates (missing or failed cumulative
  updates, end-of-support builds) are not checked.
None open from the corpus (`tests\data\process-corpus.json`, `SysmonRuleTests`). Sigma "Suspicious Encoded/Download
Execution" can be noisy on developer PCs (T6, live WARN): allow it per parent if so.

## 10. Network reputation and VPN gateways (`NetWatch`, `NetReputation`, `NetIdentity`)
Its own below-normal thread in the engine (never the detection loop, never a child process; every step in try/catch).
* **Lists** (`NetFeeds.All`): Spamhaus DROP v4 + v6 (hijacked networks, High), abuse.ch Feodo Tracker recommended (botnet
  command servers, Critical), Emerging Threats compromised hosts (Medium), HaGeZi Threat Intelligence Feeds mini, domains
  only (malware, phishing, scam, about 180,000, High). Parsed to `data\netrep\ip.txt` / `domains.txt`; entries for private /
  loopback / link-local addresses, ranges wider than /8 (IPv4) or /16 (IPv6), single-label names and the big shared
  services in `NetReputation.NeverFlag` (Microsoft, Google, Apple, Amazon / CloudFront, Akamai, Cloudflare, GitHub, ...) are
  dropped, so a damaged list cannot flood alerts. At most 2,000,000 entries per list, 32 MB per download.
* **Offline first**: the build downloads the lists (`EdrBuild` `NetRepSeed`, cached a day in `obj\tools-cache\netrep\`;
  a release build fails without them) into `seed\netrep\`; Setup copies them to `data\netrep\` when there are none or the
  package's are newer (`Installer.SeedNetLists`), so an air-gapped PC has them from the first minute. With
  `network.update` the engine downloads fresh lists once a day (`NetFeeds.UpdateAsync`: a list that fails keeps its
  previous entries; nothing is replaced when no list downloads or fewer than 100 address / 1,000 domain entries remain;
  retried hourly; engine.log says it once). `network.update = false` never goes online. `status.json` `network.lists`.
* **Checks** every 15 s (paused with `edr`, off with `network.watch = false`): established / connecting TCP connections
  (`Native\NetTable.TcpConnections`, `GetExtendedTcpTable`, owning PID -> program) to public addresses -> `network`
  "Connection to a blocklisted address" (severity of the list; `destIp`, `destPort`, `pid`, `list`, `owner`); names in
  the Windows DNS client cache (`DnsGetCacheDataTable`; each name checked at most once an hour; the name and its parent
  domains down to two labels) -> "This PC looked up a known-malicious domain" (`destHost`, `domain`, `list`; the DNS cache
  does not name the program). Each address + program / domain is reported once per 24 hours.
* **VPN / IPsec** every minute: adapters that are up and look like a tunnel (`NetIdentity.IsVpnAdapter`: PPP, or the name /
  description of Check Point "Virtual Network Adapter For Endpoint VPN Client" (Office Mode), Cisco AnyConnect, FortiClient,
  GlobalProtect, SonicWall, Pulse / Ivanti, WireGuard / Wintun, OpenVPN TAP, Zscaler, Tailscale, ZeroTier, Windows
  IKEv2 / L2TP / SSTP; Hyper-V, VMware, VirtualBox, Teredo excluded). Gateways: /32 host routes to public addresses through
  a non-tunnel adapter (VPN clients add one for their gateway, also for IPsec over UDP 500/4500) and the public remote ends
  of TCP connections of known VPN client programs (`NetIdentity.VpnPrograms`, e.g. Check Point `trac.exe` Visitor Mode).
  Each new tunnel + gateway: owner / ISP and country from RDAP (`https://rdap.org/ip/<ip>`, 10 s, cached 30 days in
  `owners.json`; only with `network.lookup`) and the lists -> Info "VPN connected to <ip> (<owner>, <country>)" or High
  "VPN gateway is on a threat list" (`kind = vpn`, `adapter`, `vpnKind`, `localIp`, `owner`, `list`). A gateway is checked
  again every minute while its tunnel is up (`NetWatch.VpnChange`): if it becomes flagged later (the daily update lists it,
  or its allow is removed) the High alert follows then, once per change. `status.json`
  `network.vpn` lists the current tunnels and gateways. A flagged connection's owner is looked up the same way.
  Every gateway that is on no list is remembered (`state.json vpnGateways`, 50 kept). The Sigma scan shows a log alert whose
  source address (`SrcIP`, `IpAddress`; `SigmaProcess.SourceIp`) is one of them as Info, with `viaVpn` and the detail
  starting "Via: your VPN gateway <ip>" (a sign-in through your own VPN is not an attack from the internet).
* Detect-only: nothing is blocked. The events are PC-wide (`EventViews` shared blade).

## 11. Clipboard check (`ClipboardWatch` in the tray, `ClipboardRules`, `ClipboardReports` in the engine)
The clipboard belongs to the signed-in session, which the engine (session 0) cannot read, so each account's dashboard
checks its own: a below-normal background thread (never the UI thread) reads `GetClipboardSequenceNumber` every 250 ms
(without opening the clipboard); only after a change does it open the clipboard once (`Native\ClipboardReader`: plain
Unicode text only, at most 128 KB, three 25 ms retries, the clipboard open only while the text is copied). Never read:
FreeEDR's own copies (the window's own process, and every text FreeEDR put there itself in the last hour, by SHA256:
`OwnClipboard`, filled by `Win32.SetClipboardText` and `Controller.CopyToClipboard`; a text starting with the
"Help me decide" header `ExplainPrompt.Header` is always FreeEDR's), text from Office apps and image editors (they render large text on demand), and content its owner
marked private (`ExcludeClipboardContentFromMonitorProcessing`, `Clipboard Viewer Ignore`, `CanIncludeInClipboardHistory` = 0:
password managers). The text is checked with `ClipboardRules.Inspect` (first 8 KB; carets / back-ticks / extra spaces
removed, en / em dashes read as `-`): a shell or script host (PowerShell, cmd /c, mshta, rundll32, `explorer <web address>`,
...) plus a fake-verification comment ("I am not a robot", CAPTCHA, verification ID) = Critical "Copied command fakes a
verification step (ClickFix)"; mshta / rundll32 / regsvr32 / certutil / bitsadmin / msiexec fetching from the web = High;
hidden-window or encoded-command PowerShell (every spelling PowerShell accepts: `-` / `/` / en dash prefix, `-w`, `-win`,
... `-WindowStyle`, `-e`, `-enc`, ... `-EncodedCommand`) = High; a download plus an execute (iex, start-process, `| bash`,
...) = High. `ClipboardRules.Swap`: a crypto-wallet address (Bitcoin, EVM, Tron, Litecoin, Monero) seen replaced within
3 s by another address of the same coin by a program that is not the window in front (the clipboard's change counter is
not used: one ordinary copy moves it 2-10 steps) (remote-desktop / VM sync, clipboard history and managers, password managers
count as in front) = High "Crypto address on the clipboard was replaced". A finding goes to the engine over the pipe
(`{"action":"clipboard", rule, excerpt (at most 300 characters, one line, secrets hidden), app, foreground}`; the same text is
sent at most once per 10 minutes). The engine (`ClipboardReports`) accepts it only over the pipe (never `inbox\` or the
helper), validates it (`PatternRules.IsValidOp`, only those fields), takes the account from the caller's token and the
severity from the rule, drops it while `realtime` is paused or a clipboard allow matches, writes at most 30 per account
per hour (`status.json` `clipboard`), and the event is visible to that account and administrators only. Off with
`clipboard.watch = false` (read by each dashboard). FreeEDR never changes or clears the clipboard; the copied text is never
stored, only the excerpt in the alert.

## 12. Enforce (`Edr.Core\Enforcement`, `Edr.Engine\Enforce.cs`)
* Per part, off by default (`enforceMode`): Running programs (`realtime`), Malware (`ioc`, `yara`, `sweep`), Network &
  sign-ins (`network` threat-list connections). Windows log check, Defender and Updates are never enforced.
* Every alert the engine writes goes through `Context.Alerted` → `EnforceWorker.Consider`, which posts the work to the
  `Context.Enforcer` worker (never the main loop). `Enforcement.Plan` acts only when the part is on and `Verdicts.Of` says
  needs-you and the alert is not a "Was this you?" question, and never on core Windows processes, FreeEDR, or
  Microsoft-signed files under the Windows folder (`NeverStop`). A Windows tool (LOLBin) only has that process ended;
  its file is never moved (`MayQuarantine`).
* Actions: end the PID after checking that it still runs the same image (`Win32.ImageAndStart`), move the file to
  `data\enforce-quarantine\<id>.quarantine` (admin-only, SHA256 + `<id>.json`), or add an outbound firewall block
  (`FreeEDR enforce: block outbound <ip>`, public addresses only). Each act writes `system` / `enforced` with `alertId`,
  `quarantineId` / `blockedIp`, and a forensic audit line. More than `Enforcement.MaxPerMinute` (5) acts in a minute:
  the part stops acting (High `enforce-tripped`) until it is switched off and on again.
* Undo: the `restore` verb (COMMANDS_AND_IPC §3); the dashboard's *Restore and trust* also adds the alert's default trust.

## 13. Built-in noise rules (2026-11-30)
* `ModelBuilder.CmdMakers`: a command line already seen with a signed (non-LOLBin) parent makes the same command line
  without a parent (typical for Windows-log rows) probably fine.
* `Verdicts.IsTestRunStartupEntry`: a Microsoft-signed `testhost.exe` / `vstest.console.exe` writing a Run key that points
  into a `Temp\...Test...` folder is Info.
* `Detection.IsTextSearch`: grep / ripgrep / findstr matching words of the tampering, credential-dump or account rules is
  built-in benign.
* `ModuleProbe.Grace`: the network-loop health check must fail for 10 minutes before an alert; the sensor canary is not
  judged in the first minutes after a resume.
* Scans write one `cve` event per package / version / path with a `cves` list.
* `Detection.IsUnixShell`: the same rules matched only in a Git-bash / sh command line (outside the Windows folder) are
  built-in benign: a real change starts sc.exe, PowerShell or another Windows tool, which is checked on its own.
* `Detection.IsOwnEngineExclusion`: Defender (MsMpEng) writing the registry record of exactly one of FreeEDR's own
  exclusions (`Exclusions\Processes|Paths\` + one of the four programs `OwnProcess.IsOwnExe` knows, or `<install>\setup-src`)
  is built-in benign; any other exclusion still alerts.
* `ModelBuilder.IsWindowsTalkingToMicrosoft`: a System32 rundll32 running as SYSTEM or a service account, or a Microsoft
  build tool in Program Files (`IsMicrosoftBuildTool`: MSBuild, dotnet, VBCSCompiler, NuGet), signed by Microsoft (catalog
  signatures count, `Native\CatalogSignature`), connecting to an address whose RDAP owner is Microsoft
  (`data\netrep\owners.json`, looked up by `NetWatch.WantOwner`) is Info.
* **Sigma twins of live alerts** (`Calm.IsLiveTwin`): a Sigma hit below critical on a Sysmon event whose `RuleName` is a
  real-time rule (not a `NeverAllowedByWildcard` one) is skipped by the scan while Running programs is not paused: the
  live check already reported or trusted that exact event. Older twins in the history are folded into the live row
  (`ModelBuilder.Correlate`), or hidden when the live alert was trusted.
* **Start-up entries once per value** (`StartupValues`, `state.json startupValues`, 5,000 kept): a Sysmon 13 Run-key write
  whose key and value (SHA256) were already seen is not reported again; a new or changed value still alerts.
* **Learning week** (`Calm.InLearningWeek`, 7 days from `installedAt`): a realtime / Sigma row below Critical judged
  *Probably fine* (signed program) with a member in that week is *learned*: Info, closed, counted in `TrayModel.Learned`;
  the end-of-week notification says how many.
* **Auto-close** (`Calm.IsStale`): a non-critical row that is not a *Was this you?* question and has no repeat for 7 days
  (against `EdrInputs.Now`, else the newest event) is closed (`Row.AutoClosed`) and leaves the open lists.
* **Broad trusts end** (`Engine.ExpireBroadTrusts`, every 6 h): a user trust `AllowRisk.Of` flags (folder-wide, every
  program, Windows tool, unsigned user folder) that is 30+ days old and unused for 30 days (after 30 days of tracking) is
  removed with the usual "Untrusted" audit event.
* Realtime alerts carry `eventTime` (when Sysmon saw it); the dashboard shows it and says when the alert was read later.
* **Noise budget** (`NoiseBudget`, `EngineContext.Event`, UI audit 11): a realtime or Sigma alert below Critical, not a
  *Was this you?* title and not a `Catalog.NeverAllowedByWildcard` rule, repeating with the same title + program + parent
  more than 20 times in 24 hours is written at most once an hour with `repeats` = how many were folded; the tray adds
  them to the group count. No pop-up for folded repeats.
* **Same Sigma activity once a week** (`NoiseBudget.SigmaActivityKey`, `state.json sigmaActivity`, 20,000 kept): title +
  program + parent + SHA256 of the command line + ISO week; skipped when the hit has neither program nor command line.
* **Allow hits** (`AllowHits`): every realtime / Sigma allow that hides something records its id and time
  (`state.json allowHits`, `status.json allowHits` with `since`); the Trusted page shows *Last used* and offers to remove
  user trusts unused for 30 days.
* **Known exploited vulnerabilities** (`KnownExploited`, scan step after OSV): downloads the CISA list
  (`KnownExploited.Url`, 32 MB at most), keeps its CVE ids in `data\kev-ids.txt` (used when the download fails) and marks
  every OSV row whose CVE or alias is on it `exploited: true`. Only those make Updates and Home red.
* **Clipboard prose** (`ClipboardRules.IsProse`): text over 600 characters, or one long sentence-like line (15+ words,
  70% plain words), is checked line by line and prose lines are skipped; a real command line inside it still alerts.
* **desktop.ini in a Startup folder** (`Verdicts.IsStartupFolderSettings`) is Info: it cannot start anything.
* Log-cleared Sigma hits name the account, process ID and log in their story line.
* **Plain titles, story line, ATT&CK** (`Plain.Title` / `Plain.SigmaFallback`, `Story`, `Attack`): every alert gets a
  plain title, an actor → action → target line and, where it maps, a MITRE ATT&CK technique (also in the SIEM export).
* **Remote Desktop scope** (`RdpScope`, admin verb `limit-rdp`): block rules `FreeEDR limited door: TCP|UDP|TCPv6|UDPv6
  3389` for every public IPv4 range except the kept networks (at most 20, each a public /16 or narrower) and `2000::/3`;
  `Sweep.Exposure` treats them as closing the door; *Open it again* (`open-door` 3389) removes them.
