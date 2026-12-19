# Current status and open items (2026-11-25)

Read for: knowing what is already broken or pending before you start, so you do not chase known FAILs/WARNs. Update this
file when you close or open an item. Closed audit findings: [DECISIONS.md](DECISIONS.md) §11.

## Test bundle
* **UI/UX audit 15 (2026-12-19)**, after `dev_build.cmd` (WARN: unsigned), not installed: `TEST RESULT: OK  pass=958 fail=0
  warn=2 skip=1`. WARNs: installed build older than the repository; the live last scan still reports the Sigma
  row limit as a failed step (fixed in this build's engine, needs the install).
* **UI/UX audit 14 (2026-12-19)**, after `dev_build.cmd` (WARN: unsigned), not installed: `TEST RESULT: OK  pass=946 fail=0
  warn=2 skip=1`, same two WARNs as below.
* **Clear UI (2026-12-19)**, after `dev_build.cmd`, not installed: `TEST RESULT: OK  pass=903 fail=0 warn=2 skip=1`, same
  two WARNs as below.
* **Quiet out of the box (2026-12-19)**, after `dev_build.cmd` (WARN: unsigned + H5; the tray link needs `vswhere.exe` on
  PATH), not installed: `TEST RESULT: OK  pass=894 fail=0 warn=2 skip=1`. WARNs: installed build older than the repository
  build; the noise check counts MSBuild / PowerShell alerts recorded before these rules.
* **Owner round 2026-11-30** (Enforce, speed, noise, UI audit 1-16), after `dev_build.cmd` (WARN: unsigned + H5) and an
  approved install: `TEST RESULT: OK  pass=801 fail=0 warn=1 skip=1` (the known noise-check WARN counts alerts recorded
  before the new noise rules). `Win32_SetClipboardText_succeeds_for_non_empty_text` also fails in a session where no
  program can open the clipboard; that stops `dev_build.cmd` at its test gate.
* **Previous full repository run** (2026-11-26, after the privacy guard and QA round 13; `dev_build.cmd` WARN: unsigned +
  the update key still on disk (H5)): `TEST RESULT: OK  pass=780 fail=0 warn=2 skip=1`. Known, do not chase:
  * WARN: the installed build is older than the repository build (live checks then describe the older version).
  * WARN: the noise check counts repeated alerts already recorded on the test PC (for example the C# test runner's own
    Run-key tests and encoded PowerShell from AI coding tools).
  * SKIP `PipeTests.A_low_integrity_folder_is_writable_from_the_sandbox`.
  * `Win32_SetClipboardText_succeeds_for_non_empty_text` fails while the session is locked; clipboard managers are
    paused by the tests and builds (`ClipboardManagers`).
  * The NativeAOT link needs `vswhere.exe` on PATH (`C:\Program Files (x86)\Microsoft Visual Studio\Installer`).
  * `--screenshot` (dev mode only) throws a NullReferenceException in `App.Screenshots` while the session is locked
    (`_window` is null).
* Not verified on an install yet: a real power loss; an existing `0.0.0.0/0` Wail2Ban trust dropped by the installed
  engine; the live GUI with Narrator / keyboard, 200 % scaling and the high-contrast theme; a real sleep/resume and VPN
  sign-in; *Close port* / *Open it again* through the real helper and firewall; Ask AI's `FocusInput` and attachments on
  real AI pages; scanner priority during a real scan; the engine's lineage for non-EID-1 events (`ancestorPids`);
  exact-chain allows end to end; the update queue with real pip / winget; the lock-screen hold of toasts; IBAN swap and
  secret clearing with a real clipboard; the welcome's trusted-app list on a fresh PC; real SignPath signing; YARA
  starting in the service session (`Sandbox.PrepareSession`).
* A release `build.cmd` stops at the signing gate (P18: no certificate; `EDR_ALLOW_UNSIGNED=1` allows an unsigned release).
* Run `tests\Run-Tests.ps1` from a shell without PowerShell 7's `PSModulePath`.

## Built, not installed (details: [DECISIONS.md](DECISIONS.md) §11; tests named per round)
| Round (date) | Tests | Still to verify on an install / live |
|---|---|---|
| Clear UI (12-19): Simple/Expert mode, 4 tabs, three lines per alert, It's fine / Block it / Ask me later, one colour rule, History reasons, review mode, week line, pop-ups only for Act now and questions | `ClearUiTests` | Simple mode on a real screen, review mode with live alerts, no weekly toast after 7 days |
| Quiet out of the box (12-19): Sigma twins, Run-key value memory, CISA known-exploited fixes, learning week, auto-close, owner-matched sign-ins, broad-trust expiry, Edge/Office/Google updater profiles | `QuietOutOfTheBoxTests` | the CISA list download as SYSTEM (`data\kev-ids.txt`), no Sigma twin after a real MSBuild connection, one Edge AutoLaunch alert at most, the learning-week toast count, a broad trust removed after 30 unused days |
| Security hygiene (11-13), QA 5 (11-14), QA 6 (11-15) | `SecurityHygieneTests`, `QaRound5Tests`, `QaRound6Tests` | - |
| Architecture audit 1 (11-15) | `ArchitectureAuditTests` | a real install/repair ACL pass, bans through the firewall worker, the sandboxed yarac64 precompile |
| Architecture audit 2 (11-15) | `ArchitectureAudit2Tests` | YARA / Hayabusa / OSV in the sandbox as SYSTEM ("YARA rules compiled", engine.log "Sandbox: RESTRICTED ...", no isolation alert), view folders and ACLs, the `forensics` helper after a real UAC prompt |
| Architecture audit 4 (11-16) | `ArchitectureAudit4Tests` | "That did not work" snackbar on a real failure; `readDropped` stays 0 on a live engine; the network watch and a scan stop at once when the service stops |
| App-security audit 7 (11-20) | `AppSecAudit7Tests` | sensor heartbeat seen on a live engine (`status.json modules.heartbeat`), Sysmon events 4/16 alerts, a real `sc config FreeEDR start= demand` / `auditpol` change caught by the module checks, a hand edit of `exclusions.json` put back, the engine-downtime alert after `sc stop FreeEDR`, `install-update` after a real UAC prompt, the ACL re-apply on `inbox\` / `user\<SID>\` |
| App-security audit 6 (11-20) | `AppSecAudit6Tests` | Ask AI on a real alert (placeholders on the AI site), Velociraptor closing after 2 h and the old password refused, the engine resealing `config\ioc-feed.key` ("sealed to the engine's own account" in engine.log), a release run with the pinned Inno Setup and the locked NuGet restore |
| Architecture audit 5 (11-20) | `ArchitectureAudit5Tests` | a real program started from a share / WebDAV path (alert with `networkPath`, no SMB/WebDAV connection from the engine), `status.pipe.rateLimited` / `commandIntake.inboxLimited` on a live engine, the IOC feed through a proxy without credentials |
| Architecture audit 3 (11-16) | `ArchitectureAudit3Tests` | file guards against a real other account; the fail-closed sandbox (if `Sandbox.PrepareSession` fails in the service session, YARA / Hayabusa / OSV are skipped with High "FreeEDR's sandbox could not isolate a scanner"); `engine.old.log` rotation |
| Tray UI/UX 3 + uninstall + winget (11-15) | (DECISIONS.md) | *Get it from the publisher*, the Store-app Settings deep link, a real uninstall, *Update as administrator* / *Install the new version*, Narrator, high contrast, 150-200 % scaling |
| Tray UI/UX 4 + automatic Ask AI (11-16) | `UiAudit4Tests` | real AI sites (Gemini, ChatGPT, Claude, Copilot; signed in / out), Edge and Firefox, Narrator on the new names (passed offline in Chrome on a local page) |
| QA 7 (11-15) | test runner reports every C# class | - |
| QA 8 (11-15), QA 9 (11-16) | `QaRound8Tests`, `QaRound9Tests` | QA 9's clipboard and VPN changes live (a real clipper, a tunnel whose gateway gets listed) |
| QA 11 (11-21) | `QaRound11Tests` | Q11-1 (generic-folder allows refused) and Q11-2 (folder-boundary match) fixed; on an install: an existing broad allow removed with a Medium event at engine start |
| QA 10 (11-16) | `QaRound10Tests` | Q10-2 on a Thai / Persian / Hijri region format in the real dashboard |
| Incident clarity 2026-11-30 (event time, unknown parents, catalog signatures, address owners, Git-bash / own-exclusion / rundll32 rules) | `IncidentClarityTests` | the owner catch-up and the rundll32 rule on a live engine, the chain view on screen |
| Owner round 2026-11-30: Enforce, speed, noise, UI audit 1-16 | `EnforceAndNoiseTests` | a real Enforce act as SYSTEM (process ended, file locked away and restored, outbound block added and removed), the helper's ENFORCE confirmation, the Defender engine exclusion and the slow-check undo on an install, Windows contrast themes on screen, Narrator with the polite / assertive messages, timing of program starts with and without Deep audit |
| UI/UX round 8 (11-26) | `UiAudit8Tests` | wording on screen (screenshots blocked by a locked session), no health alarm after a real sleep, Ask AI copy not reported, Claude Code / Codex Sigma silence after install, a Sigma sign-in through the VPN shown as Info |
| Clipboard check + network lists / VPN gateways (11-16) | `NetworkClipboardTests` | a real Check Point / Cisco / WireGuard tunnel, a real ClickFix page, a real clipper, RDAP behind a proxy, the first list download from an installed engine, the settings section in the live tray |

## Open items
* **Review of installed-build alerts (2026-12-01), generic findings:** (1) Defender's machine learning flags FreeEDR's
  unsigned programs (a `!ml` detection), including the installer while Setup runs it from `setup-src\bin\`. Setup now
  excludes the four installed program files (not verified on an install yet). The `setup-src` copy is not excluded: that
  needs Setup to call PowerShell, which the sanity suite forbids (owner decision open). Real fix: code signing (SignPath) and a false-positive submission to Microsoft for each release (owner
  step). The dashboard now labels such alerts "Defender flagged FreeEDR's own program" and no longer offers a threat-name
  trust. (2) Hayabusa's `update-rules` (git over HTTPS) can fail inside the sandbox with "No credentials were available in
  the client certificate"; it exits 0, so this was reported as "updated". Now reported truthfully; the download itself is
  not fixed yet (proposal: the engine downloads the rules archive and the sandbox unpacks it with `tar.exe`). (3) The first
  30-day Windows log check listed everyday activity from before the install as High; now such hits are FYI history
  ("before FreeEDR was installed"). Still open: judge Sysmon-sourced Sigma hits with the trusted-app profiles. (4) Remote Desktop sign-ins from
  a user's own phone or laptop over mobile networks ask "Was this you?" every time; proposal: remember a confirmed
  client name per account. Items fixed in code: see the Unreleased changelog (Defender threat ID, restore events, own
  program, login twin, rule-update reporting).

| ID | Item | Status |
|---|---|---|
| T6 | Sigma "Suspicious Encoded/Download Execution" is noisy on developer PCs | To review (Live WARN when it happens) |
| H5 | Update-signing key created 2026-11-20 (public key in `UpdateSignature.PublicKeys`) | Owner step: store the private key file (outside the repository, `%USERPROFILE%\.freeedr-keys\EDR_UPDATE_KEY.pem`) as the repository secret `EDR_UPDATE_KEY`, keep an offline backup, delete the file. Until then the release workflow fails at "Sign the installers" |

## Coverage proposals (2026-11-15) - awaiting owner decision
Gaps found in a coverage review: [DETECTION.md](../engine/DETECTION.md) §9, [WAIL2BAN.md](../engine/WAIL2BAN.md) §3.
Each proposal is approved or denied by the owner before any work; nothing is implemented yet.

| ID | Proposal | Decision |
|---|---|---|
| CR1 | Complete third-party credits: full license texts, copyright notices, AGPL source links, and the uncredited parts (Avalonia, .NET runtime, SkiaSharp/Skia, HarfBuzz, ANGLE, CommunityToolkit.Mvvm, Sigma rules, signature-base, Inno Setup); check the signature-base licence for redistributing the hash seed | **accepted** 2026-11-15 |
| CR2 | Windows security-settings check (posture blade), incl. risky-account hygiene (CR2a) | **accepted** 2026-11-15 |
| CR2a | Account hygiene from account **configuration only**, never password hashes: built-in Administrator (RID 500) enabled or renamed to admin/root; Guest enabled; extra enabled local admins; accounts with "password not required" / blank-password flag; "password never expires"; accounts with no password age. Read via LSA/SAM account metadata (`net`/`NetUserEnum` flags, `UF_PASSWD_NOTREQD`), WMI `Win32_UserAccount`. **FreeEDR never reads, exports or tests password hashes** - extracting the SAM is a credential-theft technique FreeEDR itself flags. | **accepted** 2026-11-15 |
| CR3 | Firewall profile off = High alert (also: Wail2Ban bans would block nothing) | **accepted** 2026-11-15 |
| CR4 | Wider *Open doors* port list, UDP, firewall-off profiles | **accepted** 2026-11-15 |
| CR5 | Wail2Ban coverage check: open services whose failures Wail2Ban cannot count | **accepted** 2026-11-15 |
| CR6 | More Wail2Ban sources: 4776, OpenSSH, SQL Server 18456, IIS FTP/SMTP logs | **accepted** 2026-11-15 |
| CR7 | Audit-policy check (and optional enable) for logon failures | **accepted** 2026-11-15 |
| CR8 | Windows Update / OS patch-level check | **accepted** 2026-11-15 |
| CR9 | Start-up check additions: WMI subscriptions, local admin group changes, browser extensions | **accepted** 2026-11-15 |
| CR10 | Hosts file and DNS/DoH change check | **accepted** 2026-11-15 |
| CR11 | New local account / added administrator alert (Security 4720 / 4732) | **accepted** 2026-11-15 |
| CR12 | Defender health alerts (real-time / tamper off, stale definitions) | open |
| CR13 | Remote-access tool inventory (AnyDesk, TeamViewer, ScreenConnect, RustDesk, VNC) | open |
| CR14 | Weekly security score card (CR2-CR8 summed) | open |

## Not verified yet
* *Scan with VirusTotal* for a web address uses VirusTotal's search page (`/gui/search/<escaped url>`) and *Check IP
  reputation* opens two browser tabs: both are unit-tested for the addresses they build, not yet clicked in a real
  browser.
* Release workflow on GitHub (never run: run it once with *Dry run*; it must be on the default branch; needs signing
  secrets or `ALLOW_UNSIGNED_RELEASE=1`, and push permission for `github-actions[bot]`); an end-to-end update from a
  published release; the slim `FreeEDR-Update.exe` installing over a real install.
* Interrupted upgrade, roll-back and uninstall with the current Setup (owner approval needed).
* Needs an elevated, installed engine: `netsh ... set rule ... new description` against a real ban, the helper's window
  after a real UAC prompt (the window itself is tested in `QaRound3Tests`), restore-defaults with a locked file.
* Tray: Narrator speech, 150-200 % DPI / text scaling, Windows high-contrast themes (themes: system / dark / light; high
  contrast is not mapped), real toasts, UAC decline paths, the audit export to a locked file (needs the file picker).

## Owner decisions still open
* Code-signing (P18): decided 2026-11-25 - free signing by SignPath Foundation (GPL-3.0, LICENSE added). Built: staged
  release build + SignPath steps in the release workflow (docs\agents\AGENT_WORKFLOW.md §3). Owner steps pending: make the
  repository public (re-scan history for personal data first), apply at signpath.org, create the SignPath project and
  artifact configurations (build\signpath\), set SIGNPATH_* variables and SIGNPATH_API_TOKEN. To check before applying:
  the signature-base hash seed's licence (DRL 1.1 is not OSI-approved; SignPath requires OSI licenses for all components,
  see CR1). Sysmon is not shipped (Setup downloads it from Microsoft), so it does not count.
