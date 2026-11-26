# NativeAOT, Avalonia, PowerShell 5.1, encoding and Windows pitfalls (bugs that already happened: do not reintroduce)

Read for: any C# (NativeAOT) or PowerShell edit (the test bundle, and the few Windows PowerShell calls the programs make).
Short, scan it before writing code. Avalonia-specific rules: [tray/TRAY_GUI.md](../tray/TRAY_GUI.md) §6.

## NativeAOT / C# (the product)
* Trim/AOT warnings are errors. `JsonArray.Add(jsonObject)` binds to the generic `Add<T>` (IL2026/IL3050): write
  `Add((JsonNode)x)`. Use `JsonNode`/`JsonObject`, never reflection-based `JsonSerializer` on own types.
* P/Invoke with `LibraryImport`; structs passed by `ref` must be blittable (`fixed char[]`, not `ByValTStr` strings).
* Event log bookmarks: use `EvtCreateBookmark` / `EvtUpdateBookmark` / `EvtRender(EvtRenderBookmark)` (`Native\EventSubscription`),
  never the private fields of `EventBookmark` (the PowerShell engine did that through reflection).
* A program that needs elevation declares `requireAdministrator` in its manifest; the tray starts it with
  `UseShellExecute = true, Verb = "runas"`; Win32 error 1223 = the user declined UAC.
* Windows PowerShell calls from C# (`PowerShellRunner`): pass values in environment variables (`$env:EDR_X`), never in the
  script text; remove `PSModulePath` so 5.1 loads its own modules.
* `dotnet test` must run from `src\` (global.json selects the Microsoft Testing Platform runner).
* Shell heredocs / Python string literals ate backslashes in Windows paths while editing (a backslash + n became a
  newline in the Sysmon XML, a backslash + t a tab in a .csproj): edit Windows paths with an editor, then check the file.
* The test file that looks for credential-tool strings must not contain them itself: AMSI blocks the whole script.
* Edit scripts written in Python (non-raw strings) turned `\a` into a bell character (`data\archive` became
  `data<BEL>rchive`) and `\t` into a tab in docs: write such scripts with raw strings, then grep the changed files for
  control characters.
* Sysmon's own rule texts are alert triggers: a command line that merely contains `user /add`, `wevtutil cl` or
  `Clear-EventLog` (an agent editing the Sysmon template, a code search) raises "New user or admin group change" /
  "Event log cleared". That is a true match on text, not an action; check the command line before you worry.
* A program started with `ProcessWindowStyle.Hidden` may hide its first window (a `MessageBox` too): FreeEDR-Control.exe is
  started normally because it shows a confirmation.
* `JsonNode.Parse` builds children lazily and that is not thread-safe: records shared between threads are fully
  materialized (`Rec.Parse`).
* `icacls <dir> /setintegritylevel low` needs WRITE_OWNER: it works for the engine (SYSTEM) but is "Access is denied"
  for an unelevated test run, so that test SKIPs.
* A named pipe's further instances need FILE_CREATE_PIPE_INSTANCE: the creating account needs it in the pipe's ACL
  (otherwise the second client times out); never grant it to Users (instance squatting).
* xUnit v3 analyzer xUnit1051 is an error here: pass `TestContext.Current.CancellationToken` to methods taking a token.
* wevtapi error 15011 (`ERROR_EVT_QUERY_RESULT_STALE`) / 15012: the bookmarked record is gone (log cleared or wrapped):
  restart the subscription from now, never retry the bookmark.

## Encoding (the build checks these)
* `*.ps1` must be **UTF-8 with BOM**. Windows PowerShell 5.1 reads BOM-less files as ANSI and corrupts non-ASCII characters.
* `*.yar` must be **ASCII without BOM**. YARA rejects a BOM with `error: non-ascii character` and the rule file is then
  silently skipped (YARA never worked before this was found). The engine test-compiles each rule file at start and logs any it skips.
* Do not put credential-theft tool names (the mimikatz command strings) in plain text inside `.ps1` files: AMSI/Defender
  blocks such scripts ("This script contains malicious content"). The YARA file keeps them hex-encoded.

## PowerShell 5.1 language gotchas
* `$PID` is read-only: `function f([int]$Pid)` throws on every call (silently inside `try`). Use `$ProcId`.
* `New-Object 'HashSet[string]' ($array)` spreads the array into constructor arguments (crash). Build sets with a loop.
* `$null` passed to a .NET `string` parameter becomes `""` (`[IO.File]::Replace(a, b, $null)` failed). Use `[NullString]::Value`.
* A single `PSCustomObject` has no `.Count`. Wrap results in `@()`. This includes `$x = if (...) { @(...) }`, which unrolls
  a 1-item array: write `$x = @(if (...) { ... })`.
* Variable names are case-insensitive: `$dl` and `$Dl` are the same variable. Use clearly different names.
* `Sort-Object` is not stable: rows that tie on the sort key may come in any order (the C# parity check tolerates exactly this).
* Piping a native program into `Select-Object -First n` can stop that program before it finishes. Collect with `@(...)` first.
* `Start-Process -ArgumentList` joins arguments with spaces and does not quote them. Every path argument needs its own quotes
  (`"`"$Root\x.ps1`""`) since the install folder is `C:\Program Files\FreeEDR`.
* Native stderr plus `$ErrorActionPreference='Stop'` throws (Sysmon prints its banner to stderr).
* Define a function before the first call that runs at script level.

## Process, IPC and security patterns
* Never build shell strings with interpolation (`"& '$exe' $args"`). Invoke native CLIs with argument arrays (`& $exe @args`).
* Writing directly into a monitored folder lets the consumer read a half-written file: write a `.tmp` in the same folder and
  rename. A rename needs delete access on the file (`inbox\` has W,D).
* Named kernel objects in `Global\` need an explicit ACL (`MutexSecurity`: SYSTEM + Administrators); otherwise an
  unelevated process can squat them. When testing the engine unelevated, rename its mutex.
* Keep a 50 MB size limit for real-time YARA scans (multi-GB files caused memory trouble).
* `data\download` is deleted at the end of every install: anything the engine or scan writes there must create it first.

## Windows tools
* `icacls <root>\* /reset /T` also resets `quarantine\`: apply its admin-only ACL again afterwards.
* Sysmon 15.22 crashes (0xC0000409) on `condition="end with any"`: use `contains any`. Diagnose a rejected config one
  RuleGroup at a time.
* A stuck Sysmon driver (`SysmonDrv` StopPending) makes `Sysmon64 -c` print "Sysmon is not installed. Configuration
  updated."; the config takes effect after a reboot.
* Hayabusa 4.x renamed `csv-timeline` to `dfir-timeline` and needs its own folder as working directory. It re-reports
  Sysmon rule hits as "… (Sysmon Alert)": drop them.
* NativeAOT linking needs `vswhere.exe` on PATH; `build\EdrBuild` and `src\publish.ps1` add it.
* winget (`WingetParser`) redraws its progress spinner with a bare `\r`: keep only what follows the last `\r` of a line,
  but strip a trailing `\r` first (CRLF output split on `\n`), or every line becomes empty. winget translates its column
  names, so the columns are found by position under the dashes (Name, Id, Version, Available, [Source]), counted in
  console cells (wide characters take two cells), never by their English names.
* Windows Firewall rules in the registry store (`Sweep` open-doors check): newer rule versions keep port ranges and
  keywords in `LPort2_10` / `LPort2_24`, so every `LPort*` field is part of the port list. A rule opens a port when it
  lists it, or when it has no port list and is not tied to another program or service.
* `SHQueryUserNotificationState`: 3 = `QUNS_RUNNING_D3D_FULL_SCREEN`, 4 = `QUNS_PRESENTATION_MODE` (used for "a
  full-screen game is running"). Clipboard fallback (`Win32.SetClipboardText`): `GlobalAlloc(GMEM_MOVEABLE = 0x0002)`
  and `SetClipboardData(CF_UNICODETEXT = 13)`.
* `MpCmdRun.exe -Scan -ScanType 3 -File <file>` exit codes: 0 = no threat, 2 = a threat was found (Defender then acts
  by its own settings). Start it directly with `ArgumentList`, never through `cmd.exe` (which reads `&`, `|`, `%` and
  quotes in an attacker-chosen file name).
* Machine-scope DPAPI (`Native\Dpapi`, `CRYPTPROTECT_LOCAL_MACHINE`) only stops a copy taken to another PC: any
  account on this PC can decrypt the blob, so who may read the file is decided by its ACL (`Native\AdminOnly`). The
  feed key is therefore resealed by the engine to SYSTEM's user scope (`EdrConfig.SealFeedKey`); `CryptUnprotectData`
  reads both scopes, and the scope is the `CRYPTPROTECT_LOCAL_MACHINE` bit of the blob's flags at offset 40
  (`Dpapi.IsMachineScope`).
  `icacls <root>\* /reset /T` gives every file the folder's Users-read rule again, and `File.Replace` (`JsonFile`
  `WriteAtomic`) keeps the previous file as `.bak` with its old ACL: re-apply `AdminOnly` and scrub backups after both.
* Tests that create admin-only files or folders put them under `%TEMP%` (not the source tree): an unelevated test
  account cannot delete them afterwards, and a leftover would block tools that walk `src\`. The release workflow runs
  the tests elevated on a hosted runner: pipes an elevated process creates are owned by Administrators
  (`TestAccount.OwnsTestPipes`), and the low-integrity sandbox child can fail to start from an elevated non-SYSTEM
  session (skipped there with the child's exit code; FreeEDR runs the sandbox only as SYSTEM or unelevated).
