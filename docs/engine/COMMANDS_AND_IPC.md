# Commands, IPC, pause/audit and verdicts

Read for: `src\Edr.Control` (FreeEDR-Control.exe), `src\Edr.Engine\Commands.cs`, `PatternRules` (Edr.Core), the tray's
`Services\Commands.cs` / `Controller.cs`, pause/resume, forensic audit logging. Allow schemas: [DETECTION.md](DETECTION.md) §6.

## 1. The engine's pipe, and the drop folders as the offline queue
**Primary channel: the named pipe `\\.\pipe\FreeEDR-Engine`** (`EnginePipe` in Edr.Core, `PipeServer` in the engine).
One JSON object per line (UTF-8, ≤ 64 KB). `{"op":"command","cmd":{...}}` is answered with `{"ok":..,"message":".."}`;
`{"op":"subscribe"}` keeps the connection open and receives `{"type":"changed"}` at most every 300 ms after a new event
or status write (the dashboard then refreshes at once; its timer is a 5 s safety net).
* **Who may do what is decided by the caller's Windows token**, read from the pipe (impersonation), never by the request:
  an elevated administrator (Administrators enabled: the helper after UAC) may send every engine verb; any other
  account only `resume`, `scan-now` and, over the pipe only, `clipboard` (§3). The audit user is the token's account name (also for every step of a batch).
* **ACL**: SYSTEM, Administrators and the creating account full; Authenticated Users read/write (no new instances);
  NETWORK denied (local only). Created as the first instance: if another program already holds the name, the engine
  logs it and raises "FreeEDR's command channel is blocked".
* **Clients trust only a pipe owned by SYSTEM or Administrators** (a normal account cannot create that), so a squatted
  pipe never receives a request; they fall back to the drop folders.
* Requests are queued and run on the engine's command thread (`Engine.CommandLoop`, woken by `PipeServer.Queued`;
  `PipeServer.Drain` → `Commands.Execute`), one at a time, under the engine gate (`Context.Gate`) that the detection loop
  also takes per record; slow steps (Defender PowerShell, netsh) release the gate (`Context.Outside`), so a batch of
  Defender allows never pauses real-time detection (architecture audit 2026-11-15). The client sends its own deadline (`"wait"`: its time left minus 1 s, `EnginePipe.AnswerMarginMs`);
  a request waits at most that long, and never more than 25 s. A request the main loop has not started by then is
  **abandoned** (it never runs) and answered `{"ok":false,"busy":true}`, so the caller can queue it in a drop folder
  without running it twice (QA audit 2026-11-07 round 3, finding 3). A request the main loop has taken is always
  answered with its result. Answers: `{"ok":true,"message":"done"|<note>}`; `{"ok":false,"message":"refused: ..."}`;
  `{"ok":false,"failed":true,"message":<why>}` = valid, but not carried out (`Commands.LastFailed` / `LastNote`: e.g.
  Defender kept an allow, the firewall refused a permanent ban, a scan could not start yet). `EnginePipe.Reply`:
  `Answered` (done / refused / failed), `Busy` (abandoned), `Unanswered` (sent, but no answer in time: it may still
  run, so it is never sent again), `Reached = false` (no trusted engine).
* **No account can take the pipe from the others** (audit 2026-11-07, finding 5): 16 connections at most, of which 4
  never go to subscriptions; per account (SID + elevated or not, from the client process's token via
  `Win32.PipeClientKey`) at most 4 connections and 3 subscriptions (one dashboard per session); the first line must
  arrive within 5 s; a subscriber that sends anything after `subscribe` is dropped. Lines are read in 4 KB blocks
  (`EnginePipe.LineReader`); a line over 64 KB ends the connection. Refused connections: `status.json` `pipe.refused`.
* **No account can flood the alerts or the audit log** (fifth architecture audit 2026-11-20, finding 2): an unelevated
  caller (per `PipeClientKey`, also "unknown") may send at most 30 commands per minute (`PipeServer.UserCommandsPerMinute`);
  more are answered "refused: too many requests from this account" and counted in `pipe.rateLimited`. Elevated callers
  (the helper, settings import) are not limited. `inbox\` requests are limited to 20 per 10 minutes in all
  (`Commands.InboxPerTenMinutes`, `commandIntake.inboxLimited`); a refused "Scan not started" is written as an event at
  most once per 2 minutes with the number of quiet ones; refused / invalid requests and rejected drop files are logged
  at most once a minute per kind, with a count (`LogThrottle`).

**Offline queue: the drop folders**, used only when the pipe is not reachable (engine stopped or starting); the engine
reads them at its next start and while it runs (§2, step 3):

| Folder | Who writes | Verbs the engine accepts |
|---|---|---|
| `control\` | `FreeEDR-Control.exe`, elevated through UAC (admin-only folder), and FreeEDR's own elevated programs | `pause`, `resume`, `scan-now`, `unban`, `exclude`, `unexclude`, `block`, `unblock`, `batch`, `close-door`, `open-door`, `note` |
| `inbox\` | the unelevated tray, any account | only `resume` and `scan-now` (anything else is logged "needs admin" and ignored) |

`restart-engine`, `restore-defaults`, `update-tool`, `forensics` and `install-update` are carried out by the elevated helper
itself; `set-config` is sent by the helper to the engine (which writes and seals the file) and written by the helper only
when the engine cannot be reached (then with `data\settings-accept.json`).

## 2. Flow
1. Tray `Commands.Admin`: JSON → base64 → `ShellExecute runas "C:\Program Files\FreeEDR\bin\FreeEDR-Control.exe" --payload <b64>`
   (about 32,000 characters at most: above 30,000 the tray asks for fewer items). Waits without blocking the UI, for
   the helper's real exit code (it never tries to end the elevated helper, whose window may still be answered or whose
   work may still run; after 2 minutes it says it is still waiting, after 30 minutes it reports "unconfirmed"; QA
   round 3, finding 4). UAC declined → "Cancelled, nothing was changed". Exit codes: 0 done (or queued in `control\`),
   2 refused (invalid), 3 failed (the helper's own step; details in engine.log), 4 declined in the helper's
   confirmation (also "Cancelled"), 5 not elevated, 6 too large to confirm in one window (the tray says "at most 20
   changes per approval"; `Commands.Ops` checks this first, so no UAC prompt appears for it), 7 sent but the engine did
   not answer in time (may still be carried out: the tray says so and does not repeat it), 8 valid but the engine could
   not carry it out (the reason is an event in Everything ▸ Messages), 9 queued in `control\` because no engine
   answered (runs when the engine starts).
2. `FreeEDR-Control.exe` (manifest `requireAdministrator`): payload ≤ 64 KB, valid JSON, `PatternRules.IsValidCommand`
   (known verb; batch 1-100 batchable ops each valid). The UAC prompt only names the program and any unelevated process
   can start it with its own payload, so the helper then shows the decoded request (`RequestSummary`) in its own elevated
   Yes/No window, default No (UIPI keeps unelevated programs from clicking it). The window is `Native\ConfirmWindow`, not a
   message box (which cannot scroll and could run past the bottom of the screen; QA round 3, finding 11): the request
   sits in a read-only scrolling text box, the window always fits the screen's work area (at most 85 % of its height,
   centred), Enter / Esc / closing it mean No, Tab moves between the text, No and Yes, the text scrolls with the
   arrow keys, Page Up/Down and the mouse wheel. **The window shows the whole request or the helper refuses it** (exit 6;
   audit 2026-11-07, finding 2): no value is shortened and no step is left out (more
   than 20 lines or 6,000 characters = refused); the fields that decide what an allow covers come first in a fixed order
   (`image`, `parent`, `parentSigner`, `signer`, `ancestors`, `rule`, `match`, `detail`, `raw`, `title`, `path`, ...), so
   the payload cannot push them out of view; control and Unicode formatting characters (line breaks, right-to-left
   overrides, zero-width) are replaced. Compact forms only where the content is FreeEDR's own: a trusted-app profile
   whose allows are exactly the built-in ones is one line ("Trust the app ..."), and anything added to it lists every
   allow; allows and verdicts to remove are shown as what they cover (looked up in `exclusions.json` /
   `blocklist.json`), not as ids; `set-config` is shown as the settings that change (old → new). The audit user of a
   request the helper forwards is always the elevated account's name, never what the payload says. It always works on
   the installed folder (`EdrPaths.DefaultRoot`): there is no `--root`, so a caller cannot hand it its own settings or
   Defender baseline. FreeEDR-Installer.exe has no `--root` either. Then either does the work (§3) or sends the request
   over the pipe (30 s; exit 0 done, 2 refused, 8 not carried out, with the reason in engine.log, 7 unanswered); when no
   trusted engine answers, or the engine answers `busy` (it dropped the request unrun), it writes
   `control\<time>-<rand>.tmp` and renames it to `.json` (exit 0 when the engine was busy, exit 9 "queued" when no engine
   answered: the dashboard says the engine is not running and the request runs when it starts; QA round 4, finding 9). `EngineNote.Send` (10 s) works the same way: busy
   or no engine → `control\`; sent but unanswered → not queued again (no duplicate message; finding 13).
3. Engine `CommandIntake`: **one worker thread per folder, never the main loop** (audit 2026-11-07, finding 1: any
   account can write `inbox\`, so nothing about a file there may delay detection). Every second, at most 25 `*.json` per
   folder, each taken with `Native\DropFile.Take` (NtCreateFile): the file itself is opened, never a link it names (a
   symbolic link or junction is removed, not followed); an opportunistic lock is reported, not waited for
   (`FILE_COMPLETE_IF_OPLOCKED` → "busy"); it shares read only, so nobody can write it while it is read, and at most
   64 KB are read (a larger file is removed unread); a file with more than one name (hard link) is never read, only its
   drop-folder name is removed; a file the engine may not read is removed unread; the file is marked for deletion on the
   same handle **before** its content is used (a request runs at most once). A busy file is retried after 30 s and never
   takes the place of new requests (logged once after 5 minutes). Parsed requests are queued (≤ 200) and run on the command
   thread (`Commands.RunQueued`, ≤ 50 per pass); an inbox request is recorded as "a local account (inbox)", whatever name
   it claims. A worker stuck on one file operation for over a minute raises "FreeEDR's inbox/control folder is blocked"
   (High; detection is not affected). Inbox `.tmp` files older than 2 minutes are removed the same way. `status.json`
   `commandIntake`: queued, and per folder taken / refused / waiting / stuck. `Commands.Execute` validates every request
   again with `PatternRules.IsValidOp`.
4. Tray `Commands.User` (resume, scan-now): over the pipe (5 s; the engine's note, e.g. why no scan started, is shown);
   engine not reachable or busy → `inbox\<time>-<rand>.tmp` → `.json`; when that fails too, the elevated helper. Sent but
   unanswered → "may still be carried out", not sent again.

## 3. Verbs
| Verb | Fields | Effect |
|---|---|---|
| `pause` | `blade` (`edr`, `realtime`, `malware`, `sigma`, `cve`, `wail2ban`), `minutes` (0 = until resumed: `9999-12-31T00:00:00`), `user` | sets `<blade>PausedUntil` in `state.json`; `edr`/`sigma`/`cve` stop a running scan; forensic audit (§4) |
| `resume` | `blade`, `user` | clears the pause; forensic audit |
| `scan-now` | — | starts the scan (at most every 2 min; not while `edr` is paused). Not started → "not carried out" with the reason (also an Info event "Scan not started"); one already running → done, "a scan is already running" |
| `exclude` | `blade` + list fields (`network`: `cidr` or `domain`; realtime: optional `chain`, see DETECTION §6) | adds an allow (duplicates are not added in any list; a profile tag is added to an untagged twin). A `defender` allow Defender refuses is "not carried out" (Medium "Could not add Defender exclusion"). `wail2ban` allows also unban every matching address (from the firewall's own rules, so also a ban of the last seconds); `defender` allows are applied in Defender first |
| `unexclude` | `id` | removes the allow (and the Defender allow) and any identical older copies of it. A Defender allow Defender does not remove stays listed and active: "not carried out" + Medium "Could not remove a Microsoft Defender allow" |
| `block` | `blade`, `image`, `sha256`, `ip`, `title` | verdict (§5). A ban of a trusted address or of this PC's own address is "not carried out" with the reason (Medium event "<ip> was not banned"); an address already banned is done |
| `unblock` | `id` | removes the verdict (restores a legacy quarantined file; a restore that fails keeps the verdict and is "not carried out") |
| `unban` | `ip` | removes verdicts and the firewall rule for that address, forgets its strikes |
| `close-door` | `port` (one of `Doors.Watched`, no other field) | adds inbound Block rules `FreeEDR closed door: TCP <port>` (3389 also UDP), `profile=any`, under `FirewallGate`; audit line + system event. Sent only after the dashboard's plain warning (`Doors.WarningText`) |
| `open-door` | `port` | removes those rules (weakening: the helper shows its confirmation as such) |
| `restore` | `id` (32 hex, a `data\enforce-quarantine\` item) **or** `ip` (an address Enforce blocked); no other field; batchable | moves the file back to its original path (refused if a file is there now; the ACL inherits again) or removes the `FreeEDR enforce: block outbound <ip>` rule; Info / Medium event `kind` `audit`, `action` `restore`; the dashboard's *Restore and trust* sends it in a batch with the alert's default `exclude` (weakening: confirmed as such) |
| `batch` | `ops[]` | several steps behind one UAC prompt (e.g. unblock + exclude = "move to Allowed") |
| `restart-engine` | — | helper: stop the service (waits up to 90 s) and start it (a service still stopping is waited for and started again); done only when it stopped and runs again |
| `set-config` | `config` (any of the keys in [architecture/DATA_FILES.md](../architecture/DATA_FILES.md) §2), `restart` | helper: validates and clamps each value, writes `edr-config.json` atomically, audit line + Event ID 3000; a changed `defenderMode` applies audit mode or restores Defender at once; the engine reloads the file within 5 s (`status.json` `settingsLoaded`). The dashboard sends only the values that changed |
| `restore-defaults` | — | helper: stops the service and resets only once it has really stopped (90 s; otherwise nothing is reset, exit 3), and **starts it again whatever happens** (a reset that throws part-way: exit 3, engine.log, High "Reset to defaults did not finish"; QA round 3, finding 5); `FactoryReset.Apply(everything: false)` (Edr.Core, shared with Setup's clean install): the Microsoft Defender allows added from the dashboard are removed from Defender (one Defender keeps stays listed; finding 2); default settings (keeps `installedAt`, `defenderMode`); allows = the recommended trusted apps; empty verdicts; every Wail2Ban rule removed; strikes, state, bookmarks and events (also rotated `events-*.jsonl` and `.corrupt-*` copies) deleted; pending `control\` / `inbox\` requests deleted; every account's reviewed/history/hidden/insights files deleted; logs, scan results and the event archive stay; starts the service |
| `forensics` | — (no other field) | helper only (`Forensics`; second architecture audit 2026-11-15, finding 1): refuses when Velociraptor already runs; makes the admin-only `data\velociraptor\`; creates a local-only `server.config.yaml` (`config generate --merge`: every listener on 127.0.0.1, no built-in user) and `client.config.yaml` when missing, or replaces a config that listens beyond 127.0.0.1; sets the `admin` user's password to a new random one (20 characters, about 116 bits) by typing it into `velociraptor user add` through a pseudo console (`Native\ConsoleInput`: never on a command line, in the environment or in a file); starts `velociraptor gui --datastore data\velociraptor --nobrowser` minimized; shows user name, password and address only in its own elevated window (OK); starts itself again as `FreeEDR-Control.exe --velociraptor-watch <pid>` (elevated, no window, no payload: it acts only on a PID whose image is `bin\velociraptor.exe`), which closes Velociraptor after `Forensics.SessionLimit` (2 h) and then sets a new random, never-shown password (`Forensics.Revoke`; application-security audit 6). Audit line + Application event 3000. The dashboard opens the page in the user's browser once 127.0.0.1:8889 answers |
| `install-update` | `file` (`<root>\user\<SID>\update\FreeEDR-Setup-<v>.exe` or `FreeEDR-Update-<v>.exe`), `tag`, `asset`, `sha256` | helper only (`UpdateStage`; application-security audit 7): copies the file and its `.sig` without following links into admin-only `data\update-stage\<guid>\`, checks the SHA256, that the version is newer than `version.txt`, and the signer rule (same Authenticode subject with revocation, or FreeEDR's update signature), then starts that copy with `System32` as working folder and returns; refusals are shown in the helper's own window. Audit line + Application event 3000 |
| `update-tool` | `name` (Hayabusa, YARA, OSV-Scanner, Velociraptor) | helper: `Tools.UpdateToLatest`, **only for a tool whose releases are Authenticode-signed by a pinned publisher** (`ToolSpec.Publisher`; today Velociraptor, "Rapid7 LLC"; audit 2026-11-07, finding 4): GitHub's latest release, the asset must carry GitHub's SHA256 digest and match it (transfer check), the executable must carry a valid signature of that publisher (origin check: GitHub computes its digest from whatever was uploaded), and it must answer its version query before it replaces the installed copy (roll-back otherwise). Hayabusa, YARA and OSV-Scanner publish unsigned releases: refused with "not digitally signed"; they change only with a FreeEDR release (a new pin). Version queries run in the sandbox (for a tool whose manifest demands elevation, its version resource is read). Event `kind = tool-update` (through `note`); YARA restarts the engine to recompile rules |
| `clipboard` | `rule` (a `ClipboardRules` name), `excerpt` (≤ 600), `app` (≤ 260), `foreground` (≤ 260); no other field | a finding of the dashboard's clipboard check. **Pipe only, any account** (`PatternRules.UserPipeActions`): never from `inbox\` or the helper, not in `AdminActions`. The engine (`ClipboardReports`) takes the account from the caller's token, the severity from the rule, hides secrets in the excerpt, drops it while `realtime` is paused or a clipboard allow matches, and writes at most 30 per account per hour (more = "not carried out"); the event (`blade = clipboard`) is visible to that account and administrators ([DETECTION.md](DETECTION.md) §11) |
| `note` | `blade` = `system`, `severity` (Info, Medium, High), `title` (≤ 200), `process` (≤ 260), `detail` (≤ 4,000), `kind` (status, health, tool-update), `tool`, `ok` | an event from FreeEDR's own elevated programs (`EngineNote.Send`: the helper's Defender and tool-update messages, the installer's "installation verified"), written by the engine, so the engine is the only writer of `events.jsonl` (audit 2026-11-07, finding 6). Not in `AdminActions`: the helper refuses it in a payload; the engine accepts it only from an elevated caller or `control\`; no other fields are allowed |

## 4. Pause/resume and forensic audit
Timed pauses expire automatically ("<part> resumed automatically" Info event). Every pause, resume, exclude, unexclude,
settings change and factory reset writes `[FORENSIC-AUDIT] [<UTC>] [USER: <user>] [RUBRIC: <part>] [ACTION: ...] ...` to
`data\engine.log` and Event ID 3000 to the Application log (source `wail2ban`); pause/resume/allow changes also add a
`system` event with `kind = 'audit'` (Everything ▸ Messages, CSV export in Settings).

## 5. Verdicts (`config\blocklist.json`)
FreeEDR only detects: a verdict never stops or moves a program.
| Blade | Effect |
|---|---|
| `realtime` / `ioc` / `yara` | "Flagged as a threat by you": on record; the tray offers *Scan with Microsoft Defender* and *Scan with VirusTotal* |
| `sigma` | "Confirmed as a threat by you" (past log entries; nothing to stop) |
| `wail2ban` | permanent inbound firewall block (`Expire: never`; an existing temporary block is made permanent in place, never removed first), re-applied every minute if removed by hand (only while the verdict still exists, checked under the firewall gate: [WAIL2BAN.md](WAIL2BAN.md) §1); removing it deletes the verdict before the rule; with `wail2ban.block = false` only recorded. A refused block = "not carried out" |

Every verdict writes a `system` Info event `kind = 'verdict'` and an audit log line.
