# Agent workflow: the mandatory build → test → report loop

Read for: every session that edits files (C# sources, Sysmon config, YARA rules, installer, build, tests, docs).

> Entry point for every session: [`docs\README.md`](../README.md). This file is the loop **every**
> code change goes through; [`AGENTS.md`](../../AGENTS.md) lists the same steps in short form.

## 1. Hard rules
Canonical list: [`docs\README.md`](../README.md) §1. A run with a FAIL means the change is **not done**.

## 2. The loop
```
 git status: files already changed are not yours, leave them alone
   │
   ▼
 edit (repo only; no comments in code)
   │
   ▼
 docs: fix every doc the change made wrong + docs\CHANGELOG.md "## Unreleased" (one user line, one technical line)
   │
   ▼
 developer_tools\Find_and_Remove_Comments.cmd: read the list, then  "y" | .\developer_tools\Find_and_Remove_Comments.cmd
   │                                            (only docs changed: skip this, the build and the tests)
   ▼
 dev_build.cmd  ──FAIL──► fix, repeat            (cmd.exe, full path; every gate must pass)
   │ OK
   ▼
 tests\Run-Tests.ps1 (UNELEVATED)  ──FAIL──► fix the cause, repeat from "docs"
   │
   ▼
 read tests\results\last-run.txt: look into EVERY FAIL and WARN (fix the cause, or explain why it is acceptable)
   │
   ▼
 developer_tools\Sanitize_Check.cmd: real leak = remove it; false alarm = a line in build\sanitize-allowlist.txt;
   │                                  already committed or not sure = ask the owner
   ▼
 commit and push to main (only your own files; AGENTS.md step 8)
   │
   ▼
 report: the TEST RESULT line + every SKIP that left your change untested
   │
   ▼
 (only with the owner's approval) run compiled\FreeEDR-Setup.exe → it backs up, installs, verifies, rolls back by itself
   │
   ▼
 tests\Run-Tests.ps1 again: the 05-Live suite now checks the installed copy
```
Commands:
```
cmd.exe /c "<repo>\dev_build.cmd"
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-Tests.ps1
```
Options of `Run-Tests.ps1`: `-Suite <pattern>`, `-SkipLive` (repository only), `-NoAttack`. Exit code 0 = no FAIL.
Results: `tests\results\` (git-ignored: paths and user names). C# tests alone: `cd src; dotnet test --project Edr.Core.Tests -c Release`.
Per-file logs: `Run-Tests.ps1` also writes `logs\<test file>.log` at the repository root (git-ignored), one per test file:
`logs\02-Unit.Tests.log` for each `tests\*.Tests.ps1`, `logs\QaRound13Tests.log` for each C# file in `src\Edr.Core.Tests`.
Each run overwrites the file of every test file it ran; artifacts would go to `logs\<test file>\`, cleared first.
Known, not yet fixed QA defects: the test body runs inside `KnownDefect.Expect(rank, why, ...)` (`QaRound13Tests.cs`): it
reports SKIP "QA #n expected failure" while the defect is there and FAILs once it passes (then remove the marker).
After an intended change of the dashboard model, refresh the golden files: `FREEEDR_UPDATE_GOLDEN=1` and run the C# tests once.
The golden tests never read real signatures: each fixture's `signers.json` holds the signers of its program paths, so the
result is the same on any PC (and on the release runner). A new fixture or new paths: run the golden tests once with
`FREEEDR_RECORD_SIGNERS=1` on a PC that has those programs, then check the recorded file.

The tests run unelevated on a PC; the release workflow runs them elevated on a hosted runner. There the pipe tests accept
the Administrators owner an elevated process gives its pipes (`TestAccount.OwnsTestPipes`), the "normal account" pipe
test and the sandbox tests that cannot start a low-integrity child from an elevated non-SYSTEM session are skipped with
the reason, and the release gate allows only skips whose reason is a known runner limitation (`ALLOWED_SKIPS`).

Add tests with every feature (`src\Edr.Core.Tests`), and everyday / attack command lines to `tests\data\process-corpus.json`
for detection changes (attack samples base64-encoded so antivirus does not flag the file).

**Commands (ONECMD_01, owner decision 2026-11-28).** `dev.cmd`, `dev_build.cmd` and `build.cmd` are one identical, argument-free wrapper over `build\Bootstrap.ps1` (.NET SDK check, per-user install) and the shared C# tool `build\RepoBuild` (`build\app.json`). `dev.cmd` runs `build\DevRun.ps1`; `dev_build.cmd` runs every gate through `build\ci-build.cmd --dev`; `build.cmd` checks everything first (clean, pushed, gh, notes under Unreleased, green CI, leak scan; any refusal is a red RELEASE BLOCKED banner) and then starts the Release workflow with the version `yyyy.MM.dd.HHmm`; GitHub builds, signs, tags and publishes. The workflow calls `build\ci-build.cmd` with the internal switches below.

## 3. Build gates (`build.cmd` / `dev_build.cmd`, implemented in `build\EdrBuild\`)
1. data files (`Gates.DataFiles`) and the four projects exist; `.yar` ASCII without BOM, docs/config valid UTF-8;
2. the C# tests pass (`src\Edr.Core.Tests`);
3. NativeAOT publish of `Edr.Engine`, `Edr.Control`, `Edr.Setup`, `Edr.Tray` (warnings are errors) into `obj\EdrBuild\publish`;
4. the published tray builds its model from this PC's live install (skipped when FreeEDR is not installed; `--skip-live`);
5. staging (`bin\` programs without .pdb, data files) + optional **code signing** of FreeEDR's own exes (`FreeEDR-*.exe`,
   never the third-party tools) + **EmbedTools**: the pinned Hayabusa (with rules), YARA, OSV-Scanner and Velociraptor from
   `obj\tools-cache` (downloaded once, SHA256 must match the pin, otherwise the build fails: delete the cache and build
   again), a malware hash seed (`seed\ioc_sha256.txt`, refreshed daily, WARN if the feed is down) and
   `docs\THIRD_PARTY_NOTICES.txt`; then Inno Setup, signing of
   `FreeEDR-Setup.exe`; release builds (and dev builds with `EDR_BUILD_UPDATE=1`) also build `FreeEDR-Update.exe`, the
   same package without the bundled tools and seed (`Tools.IsPackagedToolFile`; the installer keeps the installed tools or
   downloads a changed pin), for the dashboard's update; only those installers and their `.sha256` in `.\compiled`.

**Code signing (P18).** Dev builds may be unsigned (a WARN line says so). **Release builds (`build.cmd`) must be signed**
and fail otherwise; `EDR_ALLOW_UNSIGNED=1` allows an unsigned release (WARN; a signed install never accepts an unsigned update, and an
unsigned install installs an update by itself only when it carries FreeEDR's own update signature, see below). An unsigned
release build fails when no update key is compiled in (`UpdateSignature.PublicKeys` empty). To sign, set before the build:
* `EDR_SIGN_THUMBPRINT` = SHA1 thumbprint of a code-signing certificate in your certificate store, or
* `EDR_SIGN_DLIB` + `EDR_SIGN_METADATA` = Azure Trusted Signing (path to `Azure.CodeSigning.Dlib.dll` and its `metadata.json`).
Optional: `EDR_SIGN_TIMESTAMP` (default `http://timestamp.acs.microsoft.com`), `EDR_SIGNTOOL` (path to signtool.exe; default:
PATH, then the newest Windows 10/11 SDK). A configured signing that fails fails the build.

**Free signing with SignPath Foundation (owner decision 2026-11-25).** FreeEDR is GPL-3.0 open source, so the release
workflow can be signed free by [SignPath.io](https://about.signpath.io) with a certificate issued to *SignPath Foundation*.
SignPath signs only artifacts uploaded by a GitHub Actions run on GitHub-hosted runners, so the build runs in stages
(`EDR_SIGN_EXTERNAL=1`; `Gates.Sign` then signs nothing and `--stage` is required):
1. `build\ci-build.cmd --skip-live --stage programs`: every gate, tests, NativeAOT, staging; copies `FreeEDR-*.exe` to
   `obj\EdrBuild\sign\programs`.
2. upload-artifact + `signpath/github-action-submit-signing-request` (SHA-pinned, artifact configuration `programs`,
   `build\signpath\programs.xml`) -> `obj\EdrBuild\signed\programs`.
3. `--stage package` (`EDR_SIGN_EXPECT=SignPath Foundation`): `Gates.ImportSigned` checks every returned program
   (valid Authenticode, that signer), puts it back into staging, builds both installers into `obj\EdrBuild\sign\installers`.
4. the same SignPath step with configuration `installers` (`build\signpath\installers.xml`) -> `obj\EdrBuild\signed\installers`.
5. `--stage finish`: checks the signed installers, writes `compiled\` and the `.sha256` files.
The workflow uses SignPath when the repository variable `SIGNPATH_ORGANIZATION_ID` is set (also `SIGNPATH_PROJECT_SLUG`,
`SIGNPATH_SIGNING_POLICY_SLUG`; secret `SIGNPATH_API_TOKEN`), otherwise the single `build.cmd` step as before. Every
signing request waits (up to 90 minutes) for the owner's approval in SignPath. Owner steps once: make the repository
public, apply at signpath.org (open-source program), create the project with the two artifact configurations from
`build\signpath\`, link the predefined Trusted Build System *GitHub.com*, enable MFA, set the variables and the secret.
SignPath's rules this project keeps: OSI license for all components, the README's *Code signing policy* and *Privacy*
sections, product name `FreeEDR` and one version in every signed file, no proprietary code, manual approval per release.
Installed copies: a SignPath-signed update is accepted by an unsigned install through FreeEDR's own update signature
(`.sig`), as before; once installs are SignPath-signed, the signer subject stays the same for later releases.

**Privacy gate (`Gates.PrivacyScan`, `developer_tools\Privacy-Scan.ps1`).** Before the C# tests, every tracked and new
file is scanned for this PC's account / PC / host name, account SID and LAN IP, terms listed in
`..\Projects_Sensitive_Data\FreeEDR\private-terms.txt` (never committed), real e-mail addresses, public IPs not in
`developer_tools\privacy-allow.txt`, real SIDs, notes about what was seen on a real PC, and live-PC dumps (`Fixtures\live*`,
`.evtx`, `.log`, key files). A hit fails the build (values masked). The build also sets `core.hooksPath` to `.githooks`:
`pre-commit` scans what is staged, `pre-push` scans every commit being pushed and refuses `archive/*` branches. Never
use `--no-verify`. Test data is invented; IPs come from 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24.

**Credential-leak gate (`Gates.SecretScan`, `Edr.Core\SecretScan`).** After staging, FreeEDR's own `FreeEDR-*.exe` and the data
files are scanned (ASCII and UTF-16) for tokens (GitHub, GitLab, Slack, AWS, Google, AI providers), PEM private keys,
JWTs, Azure storage keys and abuse.ch keys; a hit fails the build and names the file, kind and offset, never the value.
`AppSecAudit6Tests` scan the whole repository the same way and refuse key / `.env` files, hard-coded password literals,
TLS-check bypasses, plain-HTTP addresses, a token sent outside api.github.com and secrets in log lines. A test that needs
a secret-shaped sample builds it at run time (`Fake(...)`) or uses an obvious placeholder (`ABCDEFGH`, `0123456789`, `EXAMPLE`).

**Packages.** `nuget.config` accepts only nuget.org and only signed packages (`signatureValidationMode=require`, the
nuget.org repository certificates as trusted signers); `RestorePackagesWithLockFile` writes `packages.lock.json` per
project (content hashes checked on restore): commit them, and commit their changes after a package or SDK update.

Result: `.\build.log`, first line OK / WARN / FAIL. A build installs and publishes nothing. `.\compiled` holds
`FreeEDR-Setup.exe` and `FreeEDR-Setup.exe.sha256` (plus `FreeEDR-Update.exe` and its `.sha256` when built). `build.cmd` wipes `.\compiled` first; `dev_build.cmd` does not.
Prerequisites: [install/INSTALLATION.md](../install/INSTALLATION.md) §1.

**Versions (`build\EdrBuild\Release.cs`).** Release: `EDR_VERSION`, else the `v<version>` tag on HEAD (`YYYY.M.D` or
`YYYY.M.D.N`), else a local release build `0.yyMM.ddHH.mm` (UTC) with a WARN and "(local release build <commit>)": like a
dev build it ranks below every published release, so published updates are still offered over it and never ask to
"downgrade". Dev: `0.yyMM.ddHH.mm` (UTC) plus "(dev build <commit>)", so a dev build never ranks above a
release and installing one over a release asks first. Every program's informational version is `<version>+<commit>`
(`.dirty` with uncommitted changes, WARN in release builds). Release builds must embed the malware hash seed (64 KB or
more); its fetch time and SHA256 are written to `THIRD_PARTY_NOTICES.txt` and `build.log`.

**Changelog gate** (`Release.ChangelogGate`, `Changelog.Problems`). `docs\CHANGELOG.md` must exist with a
`## Unreleased` section holding exactly the headings `### What's new for you` and `### Technical` (no other headings, no
entries outside them; a user entry needs a technical entry too; a technical-only change is fine). **Every code change
records itself**: when `src`, `build`, `config` or `rules` has uncommitted changes and the changelog has none, a dev
build WARNs and a release build fails; a commit that changed code after the last commit of the changelog fails every
build. This works before the first release tag. Once a `v*` tag exists: code changed since the tag needs Unreleased
entries, and the released sections must be unchanged since the tag (`Changelog.ReleasedKept`: corrections go into a new
entry). A tagged / `EDR_VERSION` release build needs a `## <version>` section with "What's new for you" entries.

**Update signature (`Edr.Core\UpdateSignature.cs`).** GitHub's SHA256 digest proves only that the file is the one the
release holds; whoever can publish a release controls both. Installed copies without a code signature therefore accept
an update only with `<asset>.sig`: ECDSA P-256 over `tag`, file name and SHA256, verified against the public keys compiled
into `UpdateSignature.PublicKeys`. One-time setup by the owner: `dotnet build\EdrBuild\bin\Release\net10.0-windows\EdrBuild.dll
--new-update-key <file outside the repository>` (writes the private key there and adds the public key to the source),
store the file's content as the repository secret `EDR_UPDATE_KEY`, commit and release. The private key file is kept in
`..\Projects_Sensitive_Data\FreeEDR\keys\EDR_UPDATE_KEY.pem` (owner decision 2026-12-19; never in git, also not in that
folder's own git); the build only reports where it is. The release
workflow signs both installers (`EdrBuild --sign-update <tag> <files>`) and fails when keys are compiled in but the secret
is missing or does not match. Key rotation: add the new public key, release, then sign with the new key and drop the old.

## 3a. Releases (`.github\workflows\release.yml`)
The workflow must be on the default branch to appear under Actions. **Before the first real release, run it once with
*Dry run* ticked**: it does everything up to a verified draft, then deletes the draft and its staging branch (nothing is
published, the branch is not changed). Then run **Actions > Release > Run workflow** with a version newer than the last
tag. The workflow:
1. checks the version (format, newer than every tag, no published release of it) and deletes a leftover draft or
   `release-staging/v<v>` branch of an earlier run;
2. `EdrBuild --promote-changelog <v>` moves "Unreleased" under `## <v> - <date>` (idempotent) and commits it **locally**;
   the release notes (`Changelog.ReleaseBody`) put the plain-English part first and the technical part in a collapsed
   `<details>` block;
3. `build\ci-build.cmd --skip-live` (every gate, signing, `FreeEDR-Setup.exe` + `FreeEDR-Update.exe`); with SignPath configured
   (`SIGNPATH_ORGANIZATION_ID` set) instead the staged build `--stage programs` -> SignPath -> `--stage package` -> SignPath ->
   `--stage finish` (§3, "Free signing with SignPath Foundation"), each SignPath request approved by the owner;
4. `tests\Run-Tests.ps1 -SkipLive`: a FAIL, a SKIP for any reason other than `-SkipLive`, or a suite without a PASS
   stops the release (the hosted runner is elevated; only the live permission checks depend on that, and `-SkipLive`
   skips them);
5. pushes the commit to `release-staging/v<v>` only, creates a **draft** release (invisible to update checks) with both
   installers, their `.sha256`, sizes and the marker `<!-- freeedr-release-workflow: verified -->`, downloads both back
   and compares each SHA256 with GitHub's asset digest;
6. merges the release commit into the branch and pushes it (before publishing, so a published release always has its
   changelog on the branch), publishes, and waits up to 60 s for `releases/latest` to be it;
7. removes the `FreeEDR-Setup*` / `FreeEDR-Update*` assets of every **verified** release (the marker) older than the
   **five** newest verified ones (Windows x64 is the only platform; tags, notes and history stay; releases made by hand are
   neither counted nor touched).
A failed **or cancelled** run before publishing deletes the draft and the staging branch, and when the branch was already
pushed, reverts the changelog commit there (the entries go back under Unreleased). Secrets: `SIGN_PFX_BASE64` +
`SIGN_PFX_PASSWORD` (imported, thumbprint signing) or `EDR_SIGN_DLIB` + `EDR_SIGN_METADATA`; repository variable
`ALLOW_UNSIGNED_RELEASE=1` for unsigned releases; `EDR_UPDATE_KEY` (update signature, above). Hardening: Inno Setup is pinned
(`choco install innosetup --version`, `INNO_VERSION`) and `ISCC.exe` must carry a valid signature of its publisher
(`INNO_SIGNERS`); every action is
pinned to a full commit SHA (update the SHA and its `# vX.Y.Z` comment together), `actions/checkout` keeps no credentials
in `.git\config`, the repository token is only in the `env` of the steps that call GitHub (git pushes go through the
step's `Git-Push` function), never in the build or test steps, and the imported signing certificate is deleted right
after the build (`SecurityHygieneTests` checks the file). The push needs write access for `github-actions[bot]` (allow it in
branch protection). The repository must be public: the dashboard's update check reads the API without a token.

**Changing the signing certificate's subject** (company name, place): installed copies accept an update only from the
same normalized subject (CN, O, L, S, C) or one in `AppRelease.TrustedSuccessorSubjects`. Add the new subject there, ship
that release signed with the **old** certificate, then sign later releases with the new one.

## 4. Test bundle (`tests\`, Windows PowerShell 5.1 runner)
| Suite | What it checks |
|---|---|
| `01-Sanity` | data files and projects, build/installer consistency, no PowerShell product scripts, encodings, Sysmon template, no credential-tool strings, process stops only in the Enforce worker, installer ↔ uninstaller symmetry, manifests, documentation routing |
| `02-Unit` | C#: every class in `src\Edr.Core.Tests` (named classes first, the rest reported per class by `Add-RemainingCSharpResults` in `TestKit.ps1`): rules and validation (`PatternRules`, `Ip`, `EdrConfig`), durable files (`JsonFile`, `EventWriter`, `CommandDrop`), golden dashboard models, engine internals (OSV parsing, CSV, Wail2Ban counting and ban lengths), pipe / drop-file / sandbox hardening, settings and backups, releases and updates, and the per-round audit classes (`QaRound*`, `ArchitectureAudit*`, `UiAudit*`, `SecurityHygieneTests`) |
| `03-FalsePositive` | C#: the Sysmon rules against everyday and attack command lines (`process-corpus.json`), the engine's allow decisions |
| `04-PenTest` | C#: own-process trust spoofing, command-channel abuse, CVE-update injection, damaged settings files. Live (unelevated): program/settings folders not writable, inbox refuses forbidden requests, the helper refuses to run unelevated |
| `05-Live` | the installed FreeEDR: installed = latest build, service running, heartbeat, detect-only mode, sensors, engine errors, scan steps, folder permissions, owner, tray start, Settings > Apps entry, noisy alerts |

Known open test results: [docs/history/STATUS.md](../history/STATUS.md).

Visual checks without installing: tray `--dev --root "C:\Program Files\FreeEDR" --local <copy of user\<SID>> --screenshot <dir>`
([tray/TRAY_GUI.md](../tray/TRAY_GUI.md) §5); setup window `set __COMPAT_LAYER=RunAsInvoker` then
`FreeEDR-Installer.exe --screenshot <dir>` (renders its three pages, installs nothing).

## 5. Design rules for every change
* **Monitor-only by default.** Only `Edr.Engine\Enforce.cs` may stop a process or lock a file away, and only behind the
  per-part `enforceMode` switch (owner decision 2026-11-30; plan in `Edr.Core\Enforcement`: never core Windows, FreeEDR or
  Microsoft-signed Windows files, restorable quarantine, 5 actions a minute then the part trips back to monitor). Other
  enforcement: Wail2Ban's firewall bans behind `wail2ban.block`, and a port the user closes from an open-port alert
  (`close-door`, owner decision 2026-11-25, after a plain warning; undone by `open-door` and the uninstaller).
* The engine runs as SYSTEM and must never stop: wrap new work in `Engine.Safely` and keep slow work out of the event path
  (background task or worker, bounded queues). The main loop never starts a child process: post it to
  `Context.Enforcer` / `Context.Maintenance` (`Engine.Later`), or, in a command, wrap it in `Context.Outside`. Engine state
  is guarded by `Context.Gate` (held by `Engine.Safely` and the command thread); a worker takes it only around state
  changes. Never apply ACLs recursively with `icacls /T` or through a path inside a user-writable folder: use
  `Native\SafeAcl` (by handle, no links followed).
  A parser of untrusted input runs in `Native\Sandbox` (low integrity, no privileges, Job object), never as SYSTEM.
* Work nobody awaits (a button, a menu item, a timer) goes through `.Observe()` (`Edr.Tray\Services\TaskObserver`),
  never `_ = SomethingAsync()` or `async void`; the tray and the engine never block on a task
  (`.GetAwaiter().GetResult()`, `.Result` before completion) and pass a `CancellationToken` to network I/O. A catch
  is narrow (named exception types) and either logs or applies an explicit fallback: no `catch { }` /
  `catch (Exception) { }` (`ArchitectureAudit4Tests` checks all three).
* Settings (`EdrConfig`) and the dashboard model (`Row`, `SectionModel`, `TrayModel`) are immutable records: change
  one with `Applied` / `with` and publish the new instance (`Context.UseConfig`), never edit a published one.
* The tray's UI thread does no file I/O, parsing or model building: `TrayState.RefreshAsync` (worker) publishes a
  snapshot; UI edits of tray state go through `TrayState`'s methods (they take its lock).
* Elevated programs take no folder from their caller (no `--root` in FreeEDR-Control.exe / FreeEDR-Installer.exe) and
  the helper confirms the decoded request in its own window.
* The tray is unelevated, reads the install folder and writes only its own `user\<SID>\` and `inbox\` (offline queue).
* A file in a folder an unprivileged account can write (`inbox\`, `user\<SID>\`) is opened with `Native\DropFile` (no
  link followed, no oplock waited on, bounded read) and never on the engine's main loop.
* Only the engine writes `data\events.jsonl`; another FreeEDR program sends its message with `EngineNote.Send`.
* Files the engine writes: write them with `JsonFile.WriteAtomic` / `AppendFile` / `TextLog`, never `File.WriteAll*` /
  `File.Replace`; read them with `JsonFile.ReadText` / `ReadObject` or a `FileStream` with
  `FileShare.ReadWrite | FileShare.Delete` (`File.ReadAll*` fails while the engine holds the file). No sleep-and-retry
  under `Context.Gate`.
* Engine requests go over the pipe (`EnginePipe.SendAsync`; the engine decides from the caller's token); the drop folders
  are only the fallback when the engine is down. New push notices: call `Context.Changed` / `PipeServer.Changed`.
* The engine service keeps only `EdrPaths.EnginePrivileges`: new engine code that needs another privilege must add it
  there (and say why) or fail in the field.
* New engine commands: add the verb to `PatternRules` (`AdminActions`, `BatchActions` if batchable, `IsValidOp` field
  validation) and handle it in `Commands.Execute` or `FreeEDR-Control.exe`. Only `resume` and `scan-now` from `inbox\`.
  Unelevated pipe-only verbs go in `UserPipeActions` (never `AdminActions`, never `inbox\`); verbs only FreeEDR's own
  elevated programs send (like `note`) stay out of `AdminActions`, so the helper refuses them in a payload.
* Every alert carries `blade`, `severity`, `title` and enough fields for a precise allow; add its actions in `ActionBuilder`
  and an explanation in `Hints`.
* New Sysmon rules: include-only, named, a severity in `Catalog.RuleSeverity`, an explanation in `Hints.Rules` (a test
  checks both), quiet while gaming.
* Paths only from `EdrPaths`; never hard-code `C:\Program Files`, a user name or a profile path in logic (profiles use
  `EdrPaths.ProfilesRoot`).
* Anything new the installer changes outside the install folder is recorded (`preinstall.json` / `managed.json`) and undone
  in `Uninstaller.cs`. Never lower a Windows protection setting that was stronger before FreeEDR.
* NativeAOT: `JsonNode` (no reflection serialization), code-built views (no reflection bindings), `LibraryImport`.
  Read [reference/POWERSHELL_PITFALLS.md](../reference/POWERSHELL_PITFALLS.md) before writing NativeAOT or test code.
