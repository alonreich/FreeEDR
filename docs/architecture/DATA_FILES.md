# Data files: every file in C:\Program Files\FreeEDR, settings, and the engine ↔ tray contract

Read for: changes to anything FreeEDR reads or writes (paths come from `EdrPaths` in Edr.Core), the settings file, the
status file, or the JSON helpers (`JsonFile`).

## 1. Layout
```
C:\Program Files\FreeEDR\
  bin\FreeEDR-Engine.exe, FreeEDR-Control.exe, FreeEDR-Installer.exe      NativeAOT programs
  bin\tray\FreeEDR-Tray.exe (+ libSkiaSharp.dll, libHarfBuzzSharp.dll, av_libglesv2.dll)
  bin\hayabusa\ (hayabusa.exe + rules\, config\), bin\yara64.exe, bin\yarac64.exe, bin\osv-scanner.exe, bin\velociraptor.exe
  config\edr-config.json      settings (§2)
  config\exclusions.json      allow lists (engine/DETECTION.md §6)
  config\blocklist.json       verdicts: flagged programs/rules, permanent IP bans ({items: [...]})
  config\sysmonconfig.template.xml, config\sysmonconfig.xml
  rules\custom_edr.yar, rules\ransomware.yar, rules\ioc_sha256.txt
  data\events.jsonl (+ events-<time>.jsonl, 5 kept; rotation at 20 MB)   admin-only: every account's activity
  data\views\<SID>\events.jsonl (+ 1 archive), data\views\<SID>\cve-current.json   each account's own copy (§5)
  data\status.json            engine heartbeat and state (§3), every 15 s
  data\kev-ids.txt            CVE ids of the CISA known-exploited list (public data; last good download)
  data\state.json             pauses, scan bookkeeping, already-reported sets (also startupValues: hashed Run-key values), sysmonOk, w2bReported (report-only Wail2Ban: last reported failure per address),
                              lastAlive / lastStop (engine downtime), moduleHealth (module checks), settingsSealed,
                              vpnGateways (VPN gateways on no threat list; Sigma alerts from them are Info)
  data\integrity.json         HMAC tags of edr-config.json, exclusions.json, blocklist.json (admin-only; key config\integrity.key)
  data\settings-accept.json, data\planned-stop.json   one-shot notes from Setup / the helper (admin-only): accept the
                              settings written while the engine was stopped; the next engine stop is planned
  data\heartbeat\sensor-<ticks>.canary   the engine's sensor heartbeat file (every 5 minutes; Sysmon must report it)
  data\update-stage\<guid>\   admin-only copy of a FreeEDR installer the helper checked and started (removed afterwards)
  data\bookmarks.json         one event log bookmark per subscription (no events lost across restarts)
  data\wail2ban_strikes.txt   "ip strikes epoch" per line (engine/WAIL2BAN.md)
  data\scan-result.json       steps, tool versions and counts only (no Sigma hits, start-up entries or packages)
  data\cve-current.json       admin-only (every account's Python folders); each account reads its view copy
  data\hayabusa_last_scan.csv  raw Sigma hits (admin-only: command lines from the Security/Sysmon logs)
  data\engine.log, data\scan.log, data\rules.yarc (compiled YARA); a full log (5 MB / 2 MB) is renamed to
                              engine.old.log / scan.old.log (one older segment; never rewritten in place)
  data\preinstall.json, data\managed.json, data\sysmon-original.reg   uninstall records (managed.json `enabledLogs`: event logs Setup switched on; `ownExclusions`: FreeEDR's program files Defender skips; `engineExclusion`: the engine path, kept for older versions)
  data\enforce-quarantine\        admin-only: `<id>.quarantine` (a file Enforce locked away) + `<id>.json` (original path, SHA256, alert); kept by the uninstaller
  data\backup-<time>\         previous programs (newest 3)
  data\archive\yyyy-MM-dd\<log>.xml.gz, data\archive\bookmarks.json   event-log archive (admin-only; engine/DETECTION.md §1; 90 days / 1 GB)
  data\netrep\ip.txt, domains.txt   network threat lists ("<CIDR or domain> TAB <list name>" per line; engine/DETECTION.md §10);
                              lists.json {updated, source (setup | online), ips, domains, error, lists[{name, ok, entries, error, updated}]};
                              owners.json: RDAP owner cache per address (30 days, at most 2,000)
  data\velociraptor\         Velociraptor's datastore for *Forensics* (admin-only: its local-only server.config.yaml /
                              client.config.yaml, keys and the `admin` user, whose password is new at every start)
  docs\THIRD_PARTY_NOTICES.txt   the embedded tools, versions and licenses (written by the build)
  data\download\              downloads in progress (removed after use)
  data\sandbox\               the only folder the sandboxed scanners can write (low integrity label; SYSTEM + Administrators
                              + RESTRICTED (the sandbox) only, not readable by accounts; event-log copies, Hayabusa CSV, OSV TEMP)
  control\                    admin-only requests (FreeEDR-Control.exe)
  inbox\                      user requests (resume, scan-now)
  user\<SID>\                 each account's tray files (§4)
  docs\, README.md, version.txt, install.log
  quarantine\                 only if left by a version before 2026-11-06 (restored when its verdict is removed)
```

**Admin-only inside the install folder** (`Native.AdminOnly`: protected DACL, SYSTEM + Administrators only; made by the
installer and again at every engine start). The path list is canonical in
[install/INSTALLATION.md](../install/INSTALLATION.md) §0.1. Why: `events.jsonl` (+ archives) and `cve-current.json` hold
every account's command lines, paths, sign-ins and Python folders (second architecture audit 2026-11-15, finding 4); the
engine creates `events.jsonl` admin-only and writes `cve-current.json` through an admin-only temp file. `data\sandbox\`
is SYSTEM + Administrators + RESTRICTED only (`SafeAcl.SandboxRules`). `config\edr-config.json.bak` (the previous settings
file) never keeps a plaintext feed key: `EdrConfig.Save` hides it there too (`ScrubBackup`). Everything else is
readable by every account. The per-account event views below are, so `EventWriter` hides secrets in every event field
first (`SecretScrub`; only the value becomes `[hidden]`, quotes kept; `id`, `time`, `sha256`, `blade` and `severity`
are never touched). Rules: `--password`/`-Password`/`/password:`/`/pass:`/`--token=`/`-ApiKey`/`-pw` (and secret,
client-secret, access-token, auth-token, sas) values; `cmdkey /p:x` (only the attached form: `-p x` is a port or "make
parents" in many tools); `ConvertTo-SecureString "x"`; `net user [/add] <name> <password>` (the name stays; switches and `*` are not passwords); `net use [x:] \\host\share
[/user:x] <password>`; `psexec ... -p x`; `sqlcmd`/`osql`/`bcp ... -P x`; `schtasks ... /rp x` or `/p x` (not `*`);
`scheme://user:password@host`; query values `token`, `key`, `sig`, `password`, `code`, `auth` and similar;
`Authorization:` / `Proxy-Authorization:` headers; `curl -u user:password`; connection-string `Password=`,
`AccountKey=`, `SharedAccessKey=`, `ClientSecret=`; `$env:*TOKEN* = x` / `set API_KEY=x`; and well-known token shapes
anywhere (GitHub `ghp_`/`github_pat_`, OpenAI/Anthropic `sk-`, Slack `xox?-`, AWS `AKIA`, Google `AIza`, GitLab
`glpat-`, JWTs). An allow made from a hidden command line still matches the original (`Detection.DetailMatches`
compares both forms). The same scrub runs on *Copy details* text (`Controller.cs`). *Help me decide* (Ask AI) sends the stored event as
it is (already scrubbed when written), with no profile, account or PC-name redaction (owner decision 2026-11-16;
`ExplainPrompt.Private` is kept but unused).

## 2. Settings (`config\edr-config.json`, `EdrConfig`)
| Key | Default | Meaning |
|---|---|---|
| `scanTimes` | `["06:00","18:00"]` | scan slots (24 h); a missed slot runs 5 min after the engine starts |
| `quietProcesses` | `["FortniteClient*","FortniteLauncher*"]` | starting quiet-mode list for accounts that have not picked their own (`preferences.json` `quietProcesses`); not edited on the Settings page |
| `iocFeedUrl` | Neo23x0 signature-base hash list | HTTPS only; abuse.ch exports are replaced by the default. An address with a key (query, user info, `/token/` ...) is stored with the key replaced by `(hidden)` and `iocFeedKeyed: true`; the full address is in `config\ioc-feed.key` (admin-only; written by the elevated helper / installer with DPAPI machine scope, then resealed by the engine to SYSTEM's own DPAPI user scope at its next settings load, `EdrConfig.SealFeedKey`, so only the engine can decrypt it; the helper and installer then see the hidden form and keep the key file as it is). The dashboard sees only the hidden form; sending it back keeps the stored key; a changed address that still contains `(hidden)` is refused (`EdrConfig.FeedEditProblem`) |
| `sigmaLookback` | `2d` | Hayabusa `--time-offset` (`\d{1,3}[dh]`) |
| `defenderMode` | `audit` | `audit` = ASR rules in audit mode without the two slow ones (`Defender.SlowRules`: prevalence/age cloud check, advanced ransomware) and without Controlled folder access; `deep` = all 16 ASR rules + Controlled folder access in audit mode (may slow program starts and saving); `untouched` = FreeEDR leaves Defender as it is |
| `enforceMode` | `{realtime:false, malware:false, network:false}` | per part: `true` = Enforce (the engine's `EnforceWorker` ends the caught program, locks its file away in `data\enforce-quarantine\`, or blocks a threat-list address outbound); `false` = monitor only. Old configs' top-level `enforce` key is ignored |
| `allowProfilesInitialized` | `false` → `true` after the first install | recommended trusted apps are switched on once |
| `profilesOffered` | ids of the trusted-app profiles already offered | the installer switches on a default profile only once; not edited on the Settings page, not in backups |
| `installedAt` | first install time | start of the tray's 7-day learning week |
| `wail2ban.block` | `true` | `false` = report only (no firewall rules) |
| `wail2ban.blockRdpIpv6` | `false` | inbound Remote Desktop blocked for every IPv6 address |
| `wail2ban.windowSeconds` / `failCount` | 1800 / 5 | ban after this many failures within the window (60-86400 s / 2-1000) |
| `wail2ban.maxBanPublicSec` / `maxBanPrivateSec` | 90 days / 7 days | ban length caps (W7; 300 s to 1 year) |
| `wail2ban.maxTrackedIps` | 50000 | tracked-address cap |
| `network.watch` | `true` | network threat-list check of connections, DNS names and VPN gateways (engine `NetWatch`) |
| `network.update` | `true` | download fresh threat lists once a day when the internet can be reached; `false` = keep the copy Setup shipped (air-gapped PCs) |
| `network.lookup` | `true` | ask RDAP (rdap.org) who owns a VPN gateway or flagged address (only that address is sent) |
| `clipboard.watch` | `true` | each account's dashboard checks copied text (Running programs); read by the tray from this file |

Numbers outside their range (`EdrConfig.Limits`) are clamped the same way on every read (`FromJson`) and save (`Apply`),
so the dashboard always shows the value the engine uses. The helper's audit line and the scan log show the feed address
with any user name, password or query replaced by `(hidden)` (`EdrConfig.RedactUrl`).
Obsolete keys (`enforce`, `scanTime`, `userProfile`) are dropped when the file is rewritten. Changes come from the
Settings page through `set-config` ([engine/COMMANDS_AND_IPC.md](../engine/COMMANDS_AND_IPC.md)), as a change set (only the
values the user changed); the engine checks the file every 5 s and reports the version it runs with as `status.json`
`settingsLoaded`. One rule for the hash feed (`EdrConfig.FeedProblem`: https, a host, not MalwareBazaar) in the
dashboard, the helper and every read, so a saved address is never dropped later. Settings ▸ *Back up settings* writes
`{format: "FreeEDR settings backup", version: 1, created, settings{...the keys above except installedAt,
allowProfilesInitialized, profilesOffered, maxTrackedIps}, allows{realtime, sigma, ioc, yara, cve, wail2ban, defender, network: [entries without
id/added]}}`; import turns it into `set-config` + `exclude` requests (`SettingsBackup.PlanImport`).

## 3. Engine → tray contract
| File | Notes |
|---|---|
| `data\events.jsonl` | one JSON object per line: `id, time (yyyy-MM-dd HH:mm:ss), blade, severity, title, process, detail` + optional fields (`rule, parent, ancestors[], sha256, user, sysmonId, ip, kind, threat, threatId, path, oldRule, yaraRule, yaraSkipped, yaraNotScanned, expires, strike, threshold, pid, parentPid, parentCmd, parentResolved, eventType, integrity, target, targetPid, destIp, destPort, destHost, srcPort, protocol, key, where, entry, command, port, service, profiles, list, owner, domain, adapter, vpnKind, localIp, excerpt, foreground, ...`; blades include `sweep`, `exposure`, `network` and `clipboard`). The tray tails it from a byte offset, up to the last complete line, 2 MB per tick; a shorter file means it was rotated. Unknown fields are ignored |
| `data\status.json` | `heartbeat` (older than 90 s = engine down), `engineStarted`, `version`, `mode` (`detect-only`, or `enforce` when a part is enforced; realtime alerts carry `eventTime`, the time Sysmon saw it, and the tray reads `data\netrep\owners.json` for address owners), `enforceMode {realtime, malware, network}`, `backlog`, `dropped`, `intakeDropped`, `readDropped`, `lagSeconds`, `eventWriteFailures`, `eventViews {accounts, failures}`, `edr {state, pausedUntil, error, iocHashes, yaraRules, yaraNotScanned}`, `realtime`/`malware`/`sigma`/`cve {state, pausedUntil}`, `wail2ban {state, pausedUntil, error, banned[], bansQueued, maxBans, rdp140, block, tracked}`, `sysmon {ok, message, service, driver}`, `defender {realtime, tamper, signatureAgeDays, asrBlockRules, asrAuditRules, controlledFolders}`, `defenderMode`, `scan {running, lastStart, lastEnd, ok, summary, nextDue, times}`, `blocks`, `installedAt`, `settingsLoaded` (UTC write time of the settings file the engine runs with), `archive {logs, of, written, dropped, queued, mb, lastWrite, error}`, `pipe {name, clients, subscribers, refused, error}`, `commandIntake {queued, control {taken, refused, waiting, stuck}, inbox {...}}`, `workers {firewall, maintenance: {queued, done, failed, dropped, stuck}}`, `network {state (on, off, paused), checked, connections, lookups, alerts, lists {ips, domains, updated, source, autoUpdate, error, nextUpdate}, vpn[{adapter, kind, localIp, gateways[{ip, owner, network, listed}]}]}`, `clipboard {written, limited}`, `modules {<module>: {name, ok, problems[], checks}, heartbeat {written, seen}}`, `settingsGuard {ok, reverted, accepted, lastProblem}` |
| `data\scan-result.json` | `started, finished, steps[{name, ok, message, time}], sigmaCount, sigmaLookback, sweepCount, vulnsCount, tools[{name, current, latest, outdated, url}], toolCheck` (the findings themselves reach each account through its event view: `Scanner.PublicResult`) |
| `data\cve-current.json` | `{scanned, items[]}`: the latest OSV result (only vulnerabilities with a released fix), with `owner` (SID), `python`, `fixPackage`. Admin-only; `views\<SID>\cve-current.json` holds the items with no owner or that account as owner (all for administrators) |

## 4. Per-account tray files (`user\<SID>\`)
`reviewed.txt` (one event id per line), `ignored-apps.txt` (hidden winget ids), `history.json` (updates started from the
dashboard), `preferences.json` (notification level, theme (`system` (default) / `dark` / `light`), quiet-mode list
(`quietProcesses`; missing = the PC's starting list), window (normal size and position, maximized), welcome done, learning
summary shown, last weekly summary, last page, Settings scroll position, which Settings *Advanced* parts are open,
update check on/off `updateCheck`, `lastUpdateCheck`, `notifiedVersion`, `skippedVersion`, `lastSeenVersion` for *What's
new*, `aiProvider` (gemini (default) / claude / chatgpt / copilot for *Help me decide*), `homeMoreOpen`, `size` (Settings *Size*: normal (default) / compact / large; the old `compact` key is dropped and its users get Normal), `advancedOpen.settingsPage` (Settings' *Advanced settings* open), `autoCve` / `autoApps` (automatic
updates, off by default), `autoSkip` (winget ids never updated automatically), `clearSecrets` (clear a copied secret after
60 s, on by default), `appUpdateFailures` (per winget id:
offered version, exit code, time; cleared by a success or a newer offered version)), `update\FreeEDR-Update-<version>.exe` or `update\FreeEDR-Setup-<version>.exe` (+ `.part` while downloading; verified
FreeEDR update; removed once that version is installed; Setup never stops a process started from `user\*\update\`), `insights.json` (how often each alert was marked reviewed, dismissed suggestions), `winget.txt` (last `winget upgrade` output; read at start when not older than 7 days),
`freeedr.png` (notification icon), `tray.log`.

## 5. JSON helpers (`JsonFile`)
* **Shared reads** (`FileShare.ReadWrite | Delete`, 5 retries) - another process may be writing. **Every FreeEDR reader
  of a file the engine writes must open it this way**: the engine holds its own files open (below), and an open that
  does not share write and delete fails while it does.
* **Atomic writes**: temp file next to the target, `Flush(true)`, then renamed over the target **through the handle
  that wrote it** (`Native.FileHandles.Rename`: POSIX semantics, so the replace works while dashboards hold the target
  open with delete sharing; classic rename on volumes without them). The previous content is published the same way as
  `<file>.bak`. An admin-only file gets its protected ACL at creation of the temp file (the `.bak` is made by reading
  the old file, so it needs read access: the engine has it).
* **Guarded files** (third architecture audit 2026-11-16, finding 1). Every account may read most of the install
  folder, and read access is enough to open a file in a way that refuses writers and deletes. The engine therefore
  registers its install folder (`JsonFile.GuardRoot`) and keeps a DELETE + read handle on each JSON file it writes there
  and on its `.bak` (`JsonFile.Guard`, renewed after each write while the writing handle is still open, so nothing slips
  in between): another program's open must then share read and delete, so it can neither lock the engine out nor stop
  the next replace. At start the engine guards `state`, `exclusions`, `blocklist`, strikes, bookmarks, `status`,
  `scan-result`, network owners and `cve-current` (+ `.bak`); a file already held by another program raises a High
  health alert "Another program blocks FreeEDR's settings files". A write never sleeps for more than 2 × 50 ms.
* **Appends** (`AppendFile`): one `WriteFile` at the end of the file per line (`FILE_APPEND` offset), so several
  processes can append to one file without overwriting each other. The engine keeps `events.jsonl`, each view and
  engine.log open (`HoldOpen`): a reader cannot refuse it writes, and a write never waits - when the file cannot be
  opened the line is counted as failed and the open is retried at most every 30 s. Other programs open, append and close
  (two 50 ms retries). Rotation renames the file (`events-<time>.jsonl`, `engine.old.log`) and starts a new one; it is
  skipped while another program holds the file without delete sharing. A writer that opens a file whose last byte is not
  a newline (a line torn by a power loss or crash, or NUL padding) first ends that line, so the next event stays readable
  (`AppendFile.EndsMidLine`, QA round 13).
* **Backups**: `JsonFile.WriteTextAtomic` copies the previous content to `.bak` only when it is usable; for a `.json` file
  that means valid JSON, so a damaged file never replaces the last good backup. **Lenient reads** (`JsonFile.Read` /
  `ReadObject`, `EdrInputs.ReadJson`: preferences, update history, installer records) use `.bak` when the file is empty
  or damaged (a deleted file still reads as missing) and do not rewrite it.
* **Strict reads** (settings, allows, verdicts, state): an empty/invalid file is restored from `.bak` (the damaged copy is
  kept as `.corrupt-<time>`, a High "Settings file damaged - restored from backup" event is raised); without a usable
  backup the read fails and the engine starts with empty in-memory data **without** writing it over the damaged file
  until there is real data to save.
* `EventWriter` appends under a lock. **The engine is the only writer of `events.jsonl`** (audit 2026-11-07, finding 6):
  FreeEDR's elevated helper and installer send their messages to it as a `note` request (`EngineNote.Send`: the pipe,
  or `control\` when the engine is down), so rotation (at 20 MB) never races another process. A write that fails (disk
  full, or a file the engine could not open, see Appends) is counted (`status.json` `eventWriteFailures`); at most every 10 minutes the
  engine writes the count and reason to engine.log and to the Application log (source `wail2ban`, event 4000) and
  raises "Alerts could not be recorded" (High). A failed rotation keeps appending to the current file.
* **Per-account event views** (`EventViews`, second architecture audit 2026-11-15, finding 4). Under the same lock,
  each event is also appended to `data\views\<SID>\events.jsonl` of every account allowed to see it: an account in the
  local Administrators group (direct member, `LocalGroups.Administrators`) gets every event; any other account gets the
  PC-wide events (`system`, `defender`, `exposure`, `network`, `patch`, `cve` without an `owner`, Wail2Ban except `kind = login`)
  and the events about itself (`owner` = its SID, or `user` = its `DOMAIN\name`, or its short name when no other account
  has the same one). Real-time, Sigma and start-up findings that name nobody stay admin-only. `data\views\` is SYSTEM +
  Administrators (Users may only traverse); `data\views\<SID>\` adds read for that account (`SafeAcl.ViewRules`), so only
  the engine writes there and no account can plant a link. The engine refreshes the account list at start and every
  minute (`UserFolders.RefreshViews`), rotates a view at 20 MB keeping one archive, filters `cve-current.json` into
  `views\<SID>\cve-current.json`, and counts failed view writes (`status.json` `eventViews`). Setup leaves
  `data\views\` out of its permission reset; a factory reset empties every view. The dashboard reads
  `EdrPaths.ReadableEventsFile` / `ReadableCveFile` (its view; the plain files when there is no `data\views\`, e.g. a
  test fixture).
* The dashboard's own files (`reviewed.txt`, `ignored-apps.txt`, `history.json`) are written by one background writer in
  order and atomically (`TrayState.QueueWrite`, finding 5): the UI thread changes memory under a short lock and never
  waits for disk or for a refresh, and a refresh never reloads an older copy over a newer local change.
* `CommandDrop` writes requests as `.tmp` and renames them to `.json`; the engine takes them with `Native\DropFile`
  ([engine/COMMANDS_AND_IPC.md](../engine/COMMANDS_AND_IPC.md) §2).
