# Dashboard implementation (`src\Edr.Tray`, FreeEDR-Tray.exe)

Read for: changes to the tray app. What the user sees is specified in [user/USER_GUIDE.md](../user/USER_GUIDE.md); the
files it reads in [architecture/DATA_FILES.md](../architecture/DATA_FILES.md) §3-4.

## 1. Process model
* Avalonia 12 (Fluent theme, dark variant + `Theme.axaml`), NativeAOT, `net10.0-windows10.0.19041.0` (Windows SDK
  projection for native notifications), unelevated (`asInvoker`), one instance per session (`Local\FreeEDR-Tray`); a
  second launch signals `Local\FreeEDR-Tray-Show`; the installer closes it with `Local\FreeEDR-Tray-Exit`.
* Started from `HKLM\...\Run\FreeEDR Tray`; `--show` opens the dashboard; `--toast-title/--toast-text/--toast-level`
  show one notification at start (installer; level `Error` / `Warning` uses the reminder scenario, so it stays until dismissed). `--dev` uses `-Dev` instance names; `--root`/`--local` read another folder.
* `App`: the engine's pipe pushes "changed" (`EnginePipe.SubscribeAsync`, reconnects every 5 s) → `Tick` at once; a
  5-second `DispatcherTimer` → `Tick` is the safety net. (re-entrancy guarded; a refresh asked for during a tick runs right after):
  `TrayState.RefreshAsync` (Edr.Core) runs `Refresh` **on a worker thread** (tails this account's event view
  `data\views\<SID>\events.jsonl` 2 MB per tick, re-reads files whose timestamp changed, rebuilds the model with
  `ModelBuilder` when anything changed); the UI thread only awaits it. The worker owns the working inputs and publishes an
  immutable snapshot (`TrayState.Inputs`, `EdrInputs.Snapshot`) with the model. File reading and parsing happen under the
  refresh lock only; the UI's own edits (reviewed, history, hidden apps, winget results) take a short state lock that is
  never held during disk I/O, and are saved by one ordered background writer (atomic; flushed on exit); a refresh never
  reloads an older file over a newer local edit (second architecture audit 2026-11-15, finding 5). Parsed records are fully materialized (`Rec.Parse`) so both threads
  can read them; signer lookups are cached thread-safely per path + last write (`CachedSigners`, 5,000 entries). The
  `Controller` asks for a refresh (`RefreshRequested`) instead of rebuilding itself. Then on the UI thread: new
  events → `Notifier.Consider`, `Notifier.Tick`, `WingetCheck.Tick`, `AppUpdater.Tick`, weekly summary / learning-week
  wrap-up, tray icon and menu (rebuilt only when the state changes), visible window refresh.
* **FreeEDR's own updates** (`Services\AppUpdater.cs`, `Views\UpdatePanel.cs`, `Edr.Core\AppRelease.cs`). Automatic
  check 3 minutes after start, then every 24 h (`preferences.json` `lastUpdateCheck`, so restarts do not re-check; 2 h
  after a failed check), off with `updateCheck: false`, never on a dev build (`0.*` or "dev": *Check now* only). It
  reads `api.github.com/repos/dev-user/FreeEDR/releases/latest` (drafts and pre-releases never show there; an asset
  without a SHA256 digest, outside `github.com/dev-user/FreeEDR/releases/download/`, empty or over 400 MB is not
  offered). It prefers the `FreeEDR-Update.exe` asset (no bundled tools) over `FreeEDR-Setup.exe`, and reads
  `releases?per_page=30` to combine the user notes of every release after the installed one (`AppRelease.NotesSince`;
  a 404 says no release is published yet or the repository is not public). One notification per new version (`notifiedVersion`; not for `skippedVersion`), a tray-menu entry while
  one is available. *Download and install* (`Controller.InstallUpdate`, asks first; after the checks below it starts
  FreeEDR-Control.exe `install-update`, which copies, checks again and starts Setup from an admin-only folder: the
  dashboard never runs the downloaded file itself) downloads to `user\<SID>\update\`
  (resumable `.part` with HTTP Range, 60 s stall timeout, 3 tries, free-space check; a stall or timeout is an `IOException`
  that is retried and then shown as a failed download, only *Cancel* shows "Download stopped"; an already verified file is not
  downloaded again, other downloads are deleted; installed versions are purged at start and every 6 h,
  `AppRelease.PurgeInstalled`, and by Setup after a successful install), then `AppRelease.Verify` opens the file read-only with write sharing denied,
  checks its SHA256 and the signer rule (`SignerVerdict` on the normalized certificate subject CN/O/L/S/C from
  `AuthenticodeSigners.SubjectOf`: a signed install needs the same subject or one listed in
  `AppRelease.TrustedSuccessorSubjects`, which a release signed by the old certificate announces before a certificate change;
  an **unsigned** install needs FreeEDR's own update signature, `<asset>.sig` from the same release download folder,
  ECDSA P-256 over tag + file name + SHA256, checked against `UpdateSignature.PublicKeys`; without a key or a `.sig`
  `AppRelease.AutoInstallBlocker` refuses before downloading and the card points to *Release page*) and keeps that
  handle until Setup exits, so the checked file is the one that runs. Setup starts through ShellExecute (its manifest
  asks for UAC; declining keeps it "ready to install"). The card shows phase, progress, notes and the result.
  *What's new*: after an upgrade (`lastSeenVersion` older than `version.txt`) one notification offers the "What's new
  for you" parts of every version after `lastSeenVersion` up to the installed one from `docs\CHANGELOG.md`
  (`AppRelease.NotesSinceInstalled`, `whatsnew|` activation); a first install shows none. **Interrupted update**:
  when `data\upgrade-pending.json` exists and its installer process is not running (`AppRelease.PendingUpgrade`), the
  card shows "The last update did not finish", one notification says so instead of *What's new*, and, when automatic
  checks are on and it is not a developer build, the first tick runs a check that also offers the already installed
  version again (`Check(reinstall: true)`), so Setup can finish or roll back (otherwise *Check now* does it). A `.part`
  that is already complete is only hashed and renamed (asking GitHub for bytes past its end is answered 416); when only
  the `.sig` fetch failed (`AppRelease.SignatureMissing`) the verified download is kept, the phase stays *Ready* and
  *Install* fetches the signature again.
* **Refresh keeps what the user is doing** (UI audit 2026-11-06). The engine rewrites `status.json` every 15 s, so the
  visible page is refreshed that often. Each view builds its new tree and compares `Ui.Fingerprint` (types, texts,
  colors, visibility, enabled/checked/selected state) with the live tree; an unchanged view keeps its live controls, so
  focus, caret, scroll, open menus and text selections survive. `ListPage` creates its chips once (updated in place),
  re-binds the list only when a row signature changed (keeping the scroll offset), and keeps a custom tab's panel when
  it looks the same. `DetailView` keeps *Technical details* open once opened and keeps its scroll for the same
  selection. `SettingsPage`: "Just for you" (notification level, quiet-mode list in `Preferences.QuietProcesses`, theme)
  is built once and synced on refresh (a box being typed in is left alone). The PC form compares with
  `EdrConfig.UserJson()` - the file's exact values, never the rounded display - and never rebuilds while it has unsaved
  changes (`HasUnsaved`), unless the file changed elsewhere (reset, import, the Network & sign-ins mode switch): then it is rebuilt from the
  file and the user's change set is put back (`Form.Load`) with a notice in the save bar. The save bar (`Border.savebar`)
  is pinned under the scrolled page while there are changes or a save state; *Save settings* (Ctrl+S) is enabled only
  with changes and no field error, *Discard* (Esc, asks) only with changes (Esc in the search or quiet-name box clears that box; Esc never navigates away); the Settings nav button shows an *Unsaved* badge, leaving Settings says the edits wait
  there, and hiding the tray icon offers *Save and close / Close without saving / Cancel* (`App.ExitAsked`; an
  installer-driven exit cannot wait). Save sends only the changed values (`set-config` with a change set), so a value
  changed elsewhere meanwhile (the Network & sign-ins mode switch, another admin) is never overwritten. Each PC setting is a
  `Field`: ⓘ button (`Button.info`: Tab stop with focus ring, flyout on click / Enter / Space, tooltip on hover) +
  accessible name/help text, a *Default* link while it differs from `EdrConfig.UserDefaults()`,
  an inline error (`EdrConfig.FeedProblem`, empty numbers, no scan time, folder-like quiet names); number ranges from
  `EdrConfig.Limits`; ban caps as presets (1 h ... 1 year; a file value that is none of them is its own item); a window
  in seconds that are not whole minutes is kept exactly while not edited; dependencies (ban lengths and IPv6 block need
  *Blocking*); scan times as chips + `TimePicker`; *Check logs from the last* as words, a value set by hand kept as
  its own item; the feed has *Test* (`Controller.TestFeed`, ≤ 64 MB, 30 s) and is masked with an eye toggle when it holds
  a key (`EdrConfig.FeedHasSecret`). Expert fields sit in an always-visible "MORE" block per section (`Form.Advanced`, shows
  how many fields are not at the default) inside the one *Advanced settings* expander, so there is no fold inside a fold
  (UI audit 10). A field's error is its input's help text and a polite live region; the save bar names the fields to fix
  (`Form.ErrorLabels`). *Theme*, *Size* and *Notify me about* are `ChoiceChip`s (radio buttons styled as chips, arrow
  keys move) in a `ChoiceGroup` (a named Group for UI Automation). Remove chips (quiet list, never-auto-update list, scan
  times) are named "Remove ..."; the two lists that apply at once offer *Undo*. The label column
  is one `SharedSizeGroup` for the page. The scroll position is kept in `Preferences.SettingsScroll`. After a save the page shows
  *waiting for the engine* until `status.json` `settingsLoaded` reaches the file's write time (`TrayState.SettingsActive`),
  then *active*. Sections in order: Just for you (notifications, quiet mode, theme: apply at once), Wail2Ban, Defender,
  Scans, *Reset PC settings*, Backup & import (`SettingsBackup`; the account's quiet list rides along, a feed key
  only when the user says so; a key stored in `config\ioc-feed.key` is hidden from the dashboard, so its address is left out
  and *Test* says it cannot test the hidden key; an edited address that still contains `(hidden)` is an error on the field
  and is refused by the helper too, `EdrConfig.FeedEditProblem`: a new address is typed in full), Troubleshoot (test alert, *Open
  logs* menu, restart engine), Records & forensics, Help, Danger zone (`Border.dangerzone`). Trusted-app switches flipped but not applied are kept (`AllowedPage._want`).
  Quiet mode: Enter in the name box adds it; the running-app list (`Win32.RunningApplications`, off the UI thread) is
  read again when the drop-down opens, and an app is added when it closes on a choice (or on Enter), never while the
  user arrows through a closed box; a duplicate says so. `Win32.IsGameHeuristic` ignores services, redistributables,
  helpers and updaters, and needs a window.
* **Ask AI** (`Controller.ExplainForDummies`, owner decision 2026-11-16: no review; since 2026-11-20 personal data is hidden:
  account, PC name, other accounts, e-mail addresses, machine SIDs and secrets become placeholders, `ExplainPrompt.Private`; since round 7
`PromptMask.Folders` turns this user's profile into %USERPROFILE% / %APPDATA% / %LOCALAPPDATA% / %TEMP% and another account's into
`<user-N>`, and `PromptMask.Ips` hides parts of public IPv4 / IPv6 addresses (X.X.c.d first, other masks when two would look alike;
private addresses untouched), with `PromptMask.Legend` in the prompt; the process chain is listed top to bottom with full path and PID) builds the whole story
  (`ExplainPrompt.Build`: telemetry, every recorded field, FreeEDR's explanation and advice, chain, up to 30 related
  events, per-IP activity), copies it, opens the provider and runs `Native\AiAutoPaste` on its own MTA thread (one run
  at a time). It types nothing until, for 1.5 s, the foreground window belongs to a browser (known list or the default
  `https` handler), its title has the provider's marker (`Provider.Markers`) and no sign-in words, and UI Automation's
  focused element is an editable field (Edit, or a value-pattern element that is not read-only) inside a Document
  (never the address bar), and not a password / e-mail / sign-in field. Then it waits for modifier keys and mouse
  buttons to be released, sets the clipboard again, probes again, sends Ctrl+V, checks the field's Value for a line of
  the question (`AiAutoPaste.Judge`: the line found = send; the field empty before and after = the site made the paste an
  attachment, send as `SentUnverified`; other text = stop), probes again and sends Enter (again up to 3 times while the
  question is still in the field). While the chat page is in front but the focus is not in such a field (page still
  loading, focus on the address bar), every 2.5 s (max 8) `FocusInput` looks for value-pattern elements inside the page's
  Document that are enabled, focusable, on screen, not read-only and not sign-in fields, picks one by
  `Provider.InputHints` (else the last one) and calls UIA `SetFocus`. 60 s timeout: `SignedOut` (the provider's title
  with sign-in words), `PageNotLoaded` (never a chat page), `NotReady`; the question stays on the clipboard and the
  message bar says which. The prompt asks for a plain answer and one picture of the whole story (item 6 of
  `ExplainPrompt.UserInstruction`). Providers: Gemini (default), Claude, ChatGPT, Copilot (Settings *AI provider*). *Copy details* still hides secrets (`SecretScrub`). **Forensics** asks once, then sends the `forensics` request to the elevated helper, which gives
  Velociraptor's `admin` sign-in a new random password, starts it and shows the password only in its own window
  ([engine/COMMANDS_AND_IPC.md](../engine/COMMANDS_AND_IPC.md) §3); the dashboard then opens 127.0.0.1:8889 in the
  user's (unelevated) browser once it answers. A running Velociraptor's page is just opened again.
* Message bar (`MainWindow.Snack`): information hides after 6 s (10 s with a button), errors after 15 s (UI/UX round 5); every
  message also goes to the header bell's history (last 40, red count of unseen errors, *Clear*); the
  countdown waits while the pointer is on the bar or keyboard focus is in it and starts again when they leave (WCAG 2.2.1);
  optional action button (*Undo* after *Ignore* / *Yes, it was me*, *Show in folder* after the audit export,
  *Back to Settings*); announced by screen readers (`AutomationProperties.LiveSetting`). Actions that cannot do anything
  (missing log, declined UAC for Velociraptor, file gone, no VirusTotal hash, no app for .md) say why.
* Accessibility: list rows are named for screen readers (`ListPage` `ContainerPrepared` -> `RowItem.SpokenName`: badge, title, sub-line, time) and get a focus ring (`ListBoxItem:focus-visible Border.row`); the top tabs add ", current page" to the active tab's name (`MainWindow.RefreshNavNames`); an empty selection opens no right-click menu; incident-chain colours use themed `Palette` brushes. `Ui.Btn` names every button by its label (icon buttons have panel content); Home tiles are `LinkTile`
  (focusable, Enter/Space, an invokable button for UI Automation); nav buttons carry their badge count; danger dialogs
  make Enter and the first focus *Cancel*; muted text `#95A3BD` (>= 4.5:1 on cards and selected rows); reviewed rows use
  a darker card instead of opacity. The welcome window (UI/UX round 7: one screen "You're protected" + *Got it*; `NotifyLevel` is always `important`; *Got it* turns on only `WelcomeWindow.AutoTrusted` = `Profiles.All` with `Default` and `Profiles.IsInstalled`, never a profile just because its app is installed) can be resized; its X (`WelcomeWindow.Skipped`: a user close,
  not a programmatic one such as the installer's exit) sets `welcomeDone`, so the tour does not return at every sign-in.
* **Simplified look (UI/UX round 7, owner-approved S1-S13):** Home's top card is a traffic light (`HomePage.Light`: red
  *Act now: N* = needs-you rows whose `Verdicts.Danger` is `act`, or the engine down; yellow *N things to check*; green
  *All good*) with one button (*Show me* opens `TrayModel.NeedsYou[0]` in the incident window; *Check this PC* when
  green); the module cards, recommended updates and health sit in the folded *More*.
  Part names: Running programs (`edr`), Malware, Windows log check (`sigma`), Network & sign-ins (`wail2ban`), Updates;
  Settings' Wail2Ban card is *Password-guessing guard*. Rows, details and the incident window show one badge
  (`Verdicts.Danger`: *Act now* / *Check* / *Was this you?* / *FYI*) instead of verdict + severity. Every action bar shows
  at most three buttons (`ActionBuilder.MainChoices`: Yes / No or Ignore / Trust or Ignore / Close port, plus
  *Help me decide* = Ask AI); the rest is under *More options* and in the right-click menu.
* **One vocabulary (UI/UX round 8, two-list words since UI audit 11):** good = *Trusted*, bad = *Blocked*, one-off hide =
  *Later* (since UI audit 14). *Later* / *Show again* (`MarkReviewed` / `MarkUnreviewed`: hide one alert, it comes back; also CVE and app
  updates), *Trust* / *Untrust* (every exclusion: `Allow*`, `TrustApp`, `TrustFolder`, `MoveToAllowed`, `RemoveAllow`;
  Defender exclusions say *Trust in Defender*), *Block* / *Unblock* (also Sigma), *Block IP* / *Unblock*. Tabs: *Open* /
  *Later* / *Trusted* / *Blocked*; Updates: *Security fixes* / *App updates* / *Updated* / *Later* / *Tools*; All
  adds *Messages*; Trusted: *Apps* / *Your trusts* (also Wail2Ban IPs) / *Blocked* / *Later*. `Catalog.Sections`
  sub-names follow the tabs. The helper's confirmation (`RequestSummary`) says *Trust* / *Untrust* / *Block* / *Unblock*. Action labels are at most five words, no
  parentheses (*Full incident*, *About this app*); long setting explanations live in the ⓘ tip. Internal names
  (`reviewed.txt`, `MarkReviewed`, `exclusions.json`) are unchanged. Details facts with a technical word get an ⓘ (`Ui.InfoTip`,
  `Edr.Core\Glossary.ForFact`). Settings shows *Just for you*, *Automatic updates* and *Closed ports*; everything else
  is in the *Advanced settings* `Expander` (`Preferences.AdvancedOpen("settingsPage")`; opens by itself while searching or
  with unsaved changes). *Size* (`Preferences.Size`): *Normal* (default, scale 1.0, min 980 x 620), *Compact*
  (0.9) or *Large* (1.12), applied by a `LayoutTransformControl` (`MainWindow.ApplySize`, `ScaleOf`); `MainWindow.FitMinSize`
  never sets a minimum larger than the screen's work area and uses 1.0 when Large would not fit (re-applied on
  `Opened` and `ScalingChanged`). While the message bar shows, `MakeRoomForSnack` pads the page by its height. Trusted-app
  switches not applied yet (`AllowedPage.HasPending`) give the Trusted tab a *Not applied* badge, a message when leaving
  and an *Apply and close / Close without applying / Cancel* prompt on quit. `Dialogs.Choose(danger: true)` makes the
  last choice (Cancel) the default and focused button (the broad-trust warning). After *No, it wasn't me* the message
  says the answer and the alert's next step (`Controller.NotYouText`). Tray menu: status,
  *Open FreeEDR*, *Check this PC*, *Pause pop-ups for 1 hour* (`Notifier.PausedUntil`, held toasts come as one summary),
  *Update available* when offered, *Quit FreeEDR tray...* (asks first, `App.QuitText`: pop-ups and the clipboard check stop).
* **Network & sign-ins views**: the page's `ListPage` takes `viewOf` (`MainWindow.DirectionOf`: VPN rows, `network`
  trusts and `network` alerts are *out*, the rest *in*) and shows two exclusive view chips above its tabs, *Incoming
  network traffic* / *Outgoing network traffic* (`ListPage.SetView`, `ViewChanged`); tab counts follow the view. The
  header shows one switch for the view (`MainWindow.DirectionSwitch` -> `PartSwitch`; no in-app confirm, UAC and the helper ask): *Block password guessers* (`wail2ban.block`) or
  *Block bad servers* (`enforce` part `network`); the module banner no longer carries an Enforce switch on this page.
* Navigation (UI/UX round 5): a header (shield, mode pill *Warn only* / *Blocking on* / *Blocking: ...* (`Clear.ModeWord`), *Protection on/off* (`Clear.HeaderLine`), message bell) over a tab strip
  (`Button.tab`, `MainWindow.Pages`): Home, **All** (key `all`, the page `activity`), one page per
  `Catalog.Modules` entry (live = `edr`, malware, sigma, intrusion = `wail2ban`, updates = `cve` + `apps`), Trusted
  (`allowed`), Settings. Module pages and All share the tabs **Open** (rows not ignored, pinned / needs-you first) /
  **Ignored for now** (`Row.Muted`) / **Trusted** (list 2; Intrusion and All add VPN gateways, `MainWindow.VpnRows`, row
  kind `vpn`) / **Blocked** (list 1); All adds *Messages* and part filters. Update rows (`app`, `hidden`, `cve`, `hist`) show a third line (`RowView._path`, tooltip = full
  text) from `Services\Locations` (off the UI thread, 60 s cache, ARP list re-read every 10 min): apps through
  `Uninstaller.FindArp` + `FolderOf` + `ItemLocation.MainProgram` (DisplayIcon exe, else the folder's exe named like the
  app, never uninstall/setup/update helpers, else the largest), CVE rows through `ItemLocation.PythonOf` + `CveFolder`;
  PIDs from a process snapshot. A resolved location refreshes the visible page; `ActionBuilder.For(..., locationOf)`
  adds *Open file location* (`explorer /select`). Updates tabs: *Security fixes*, *App updates*, *Updated*, *Hidden*, *Tools*; the
  banner shows the update queue (`Services\UpdateJobs`: one job at a time, hidden window, output captured, *Cancel* while
  waiting, *Show what is happening*), the header *Install all fixes*, *Update all apps* and the *Auto-install security
  fixes* / *Auto-update apps* checkboxes. The page `activity` keeps its legacy keys. Legacy keys (`network`, `activity:edr`, ...) are mapped; `activity` with an
  event id opens the module page that holds it (`PageOfEvent`, also for `Row.Related`). Module pages: `ListPage.SetBanner`
  with `ModuleStatus.Of` and Pause/Resume of the module's `PauseBlade`; tabs *Open* (verdict not Info, or pinned), *Info
  only*, the section's list 1, *Trusted*. Updates header: winget *Check apps* (`WingetCheck.CheckNow`, last check time or
  problem) and *Update all apps*. Tab chips show a count for the first tab and every `ListTab.Counted` one (Updates: *App
  updates*, *Security fixes*); entering Updates without a selection moves off an empty counted tab to one with rows
  (`ListPage.PreferTabWithRows`); the *App updates* empty text follows winget's state (`MainWindow.AppsEmptyText`:
  checking / problem / not checked yet / up to date). Rows show their module tag only in Everything (`RowView(showTag)`);
  a module page holds one module.
* **Uninstall** (`ActionKind.Uninstall`, one `app` / `hidden` / own `cve` row; More actions and the right-click menu):
  `Edr.Core\Uninstaller.Resolve` off the UI thread: an ARP entry (HKLM 64/32 + HKCU `...\Uninstall`, `ParentKeyName`
  skipped) whose DisplayName matches winget's name (a name winget cut with "…" by prefix; same version preferred) runs its
  own `UninstallString` through ShellExecute without a shell (MSI always `msiexec.exe /x {GUID}`; an unquoted path is cut
  at the first existing `.exe`; `NoRemove` or no uninstaller -> Installed apps), with *Open Programs and Features*
  (`control.exe appwiz.cpl`) as the second choice; else an MSIX package of this account (AppModel repository in HKCU,
  `ms-resource:` names through `SHLoadIndirectString`) by package name = winget ID or display name ->
  `ms-settings:appsfeatures-app?<family name>`; else a DISM feature name -> `OptionalFeatures.exe`, a capability ->
  `ms-settings:optionalfeatures`; else `ms-settings:appsfeatures`. CVE rows: `<SafePython> -m pip uninstall <pkg>` (no
  `-y`: pip asks; pip / setuptools / wheel refused; another account's package refused). `Dialogs.Choose` shows where and
  the exact command first; settings URIs must pass `Shell.IsSafeSettingsUri`; a declined UAC prompt is reported as
  nothing uninstalled; afterwards `WingetCheck.CheckSoon(5 min)`.
* **winget results** (`Controller.UpdateApps`): each winget window is a kept `Process` (`Shell.Start`; *Update as
  administrator* through runas); its exit code goes through `WingetResult.Explain` (reason, permanent or not, fix) and is
  stored per account in `preferences.json` `appUpdateFailures` (id, offered version, code, time; success or a newer offered
  version clears it; a failed run is taken out of *Started here* at once, so the app stays under *App updates* with its fix). The row's sub-line shows "Last update failed ..."; `ActionBuilder.For(..., appFailure)` puts the fix
  first (*Update as administrator* / *Install the new version* = `winget install --id <id> -e --force` + *Uninstall* /
  *Get it from the publisher* for `0x8A15008E` / `0x8A150014` / `0x8A15002B`, where winget offers the new version only as
  another installer type: `WingetCheck.Show` runs `winget show --id <id> -e`, `WingetPage.Pick` opens a GitHub repository's
  `/releases/latest`, else Homepage / Package Url / Publisher Url / Release Notes Url (https only, no user info), else a
  web search for "<name> official download"; a run that ends with such a failure asks once to open the pages);
  *Update all apps* leaves permanent failures out and says so; one message lists what updated and what did not, with the
  reason, code and advice; the winget list is checked again 20 s after a clean run (2 minutes otherwise).
* While an elevated request runs (`Commands.Busy`), only actions that go through the helper are disabled
  (`ActionBuilder.NeedsAdmin`, `Controller.CanRun`), in `ActionBar` and in the list's right-click menu alike.
* List search (UI audit 2026-11-16): a search or part filter that hides every row shows "No row in this tab matches ..."
  and *Clear search and filters*; ✕ next to the box and Esc clear it. Chip counts follow `ListTab.CountIf` (module
  *Open* and Intrusion *Sign-ins & open doors* count `Row.NeedsYou`, like the tab badges; tooltip "N need you, M in this
  list"). The header reads "Protection on" (Expert adds "· last check-in HH:mm:ss"; the tooltip always has it).
* Verdicts and counts: `ModelBuilder` sets `Row.PlainTitle` (`Plain.Title`), `Row.Verdict/VerdictWhy` (`Verdicts.Of`:
  pinned or Critical or a High `sweep` finding → needs-you; Defender audit, Low/Info → info; a trusted signer of the actor
  (for LOLBins: the parent) or a group of ≥ 5 (Medium) / ≥ 20 (High) → probably-fine; otherwise needs-you).
  `SectionModel.Attention` and the tab badges count open needs-you rows; `TrayModel.NeedsYou` (sorted pinned, severity,
  time) feeds Home and the hero sentence. `ModelBuilder.Correlate` merges a Sigma row into a live row with the same command
  line, into an internet-login row with the same `SrcIP`, and Sigma rows with the same plain title and event minute
  (`Row.Related`, `Row.SeenBy`); `Controller.EventsOf` includes `Related`, so reviewing acts on all of them.
* Elevated requests (`Controller.Send`) no longer ask in the dashboard first (UI/UX round 5): UAC, then the helper's own
  `ConfirmWindow` (the trusted confirmation). A done request offers **Undo** (`UndoLast`: unexclude the new allow ids,
  unblock new verdicts, unban, re-add removed allows). Broad allows (`ActionBuilder.IsBroad`) first show
  `Controller.ConfirmBroad` (what it hides, why it is risky, *Allow only this exact chain* / *Trust it all anyway* /
  *Cancel*). Updates (`Controller.UpdateCve` / `UpdateApps`) are queued in `UpdateJobs`; `AfterPip` checks `pip show`
  against the fixed version, `AfterWinget` reads winget's code; `Controller.AutoUpdates` (tick) queues them by itself when
  `autoCve` / `autoApps` are on (once per item per 20 h, `autoSkip` respected). **Lock screen**: while
  `Win32.IsSessionLocked`, `App.ShowDashboard` is deferred, `Dialogs` wait, and `Notifier` holds toasts (replayed, or
  one digest, on unlock); the engine-down toast waits `Notifier.DownGrace` (2 min) after a resume and has no reminder
  scenario. The *Was this you?* answers are *Yes, it was me* /
  *No, it wasn't me* / *No - ban this IP* on Home, in the details pane and in notifications.
* List pages: the details pane is 42 % of the page width, 300-400 px, so the list keeps room at the minimum window size
  (980 x 620). Custom tab panels (Trusted apps, FreeEDR tools) are left-aligned with the header (max 1000 px). Trusted
  apps' *Apply changes* is enabled only while a switch differs from what is applied (tooltip says why, also disabled).
* Bounded memory: `EventTail` keeps 10,000 events (`EDR_EVENT_CAP`), evicted events keep their group counts, last bans
  and pinned "Was this you?" items (`EdrInputs.RecordEvicted`).
* `EventTail` follows the events file by identity (volume + file index, `Win32.FileIdOf`), not only by length: another
  file (rotation, or a file deleted and written again) is read from its start even when it is already longer than the
  old read position. When the file is gone or replaced and no `events-*.jsonl` archive exists, the history was deleted
  (reset to defaults, clean install): the list and the evicted aggregates are emptied (`WasReset`, `EdrInputs.ClearHistory`)
  so the old alerts do not come back as unreviewed. A rotation always leaves an archive, so its events stay.
* Elevated requests (`Services\Commands.Admin`): the tray waits for the helper's real exit code (`FromExitCode`) and
  stays busy until then; it never tries to end the elevated helper. After 2 minutes (`SlowAfter`; its window still
  open, or a tool download) it says it is still waiting (`Commands.Slow`); after 30 minutes it reports *Unconfirmed*.
  Results: *Unconfirmed* (no answer in time: may still be carried out, do not repeat yet), *Incomplete* (the engine
  could not carry it out: the reason is an event in All ▸ Messages), *Queued* (also `Commands.User` writing
  `inbox\`: nothing changed yet, it runs when the engine starts); exit codes:
  [COMMANDS_AND_IPC](../engine/COMMANDS_AND_IPC.md) §2.1. `Commands.User` (resume, scan-now) shows the engine's own
  reason (`LastMessage`), e.g. why a scan did not start.
* Closing the dashboard hides it; *Hide the tray icon* exits the tray (protection keeps running).

* Crash recovery: `Win32.RegisterRestart("--restarted")` at start (not in `--dev` / screenshot runs): Windows restarts
  the tray after a crash or hang (it must have run 60 s); "Hide the tray icon" and the installer's stop are clean exits.
* Home shows a red banner "The FreeEDR engine is not responding" (heartbeat older than 90 s) with *Restart engine*
  (elevated helper) and *Open engine log*.

* **Owner round 2026-11-30.** *Monitor / Enforce* per part (`MainWindow.EnforceHeader` / `PartSwitch` in the page header: *Stop what it catches*
  (Running programs), *Lock away malware* (Malware), *Block bad servers* (Network & sign-ins); Enforce pill on Home tiles; `Controller.SetEnforce` = `set-config` `enforceMode`); an alert
  Enforce acted on shows *Stopped by Enforce* and offers **Restore and trust** (`ActionKind.RestoreAndTrust`,
  `Controller.EnforcedFor` finds the `system`/`enforced` event by `alertId`). Engine down: `TrayState.EngineProblem`
  (`Edr.Core\EngineDiagnosis`, at most once a minute) explains a missing service / engine file / Defender quarantine and
  offers *Open Windows Security* + *Get FreeEDR Setup* instead of *Restart engine*. Tray icon: `act` (red, `ShieldState.Alert`)
  only for Act-now rows, `attention` (yellow) only for "Was this you?"; `App.IsQuiet` sends no toast for probably-fine,
  ignored or trusted rows. Home's traffic light: red Act now / yellow Was this you? / green otherwise (check-only alerts are
  "Nothing urgent"); *Show me* opens the first Act-now row (`HomePage.ShowMeTarget`), cards sort Act now, questions, rest.
  The incident window closes itself once a choice changed the row (`IncidentWindow.CloseIfHandled`; the action bar is off
  while a choice runs). Windows contrast themes: `App.ApplyContrast` overrides the theme brushes with `GetSysColor` colours
  and `Palette.ApplyHighContrast`. Chain: `DetailView.ChainView` (boxes top to bottom, full path + PID, "did this" in red,
  "touched" target) and a lineage tooltip on list rows. Keys in lists: Ctrl+F search, Enter full incident, Delete ignore.
  Messages naming *All > Messages* get a *Show why* button (`Controller.ShowMessages`); info messages are polite live
  regions, errors assertive. Settings > Microsoft Defender > *Deep audit* (`defenderMode` `deep`).

* **Incident clarity (2026-11-30, second pass).** Shown times are `ModelBuilder.WhenOf` (the event's own time) with a
  "read it later" note (`NoticedLate`). The chain (`DetailView.ChainView`, full path + PID per box, "did this" in red,
  "touched" target, an exited parent as "Process <pid>, already closed" or named by `ModelBuilder.ParentGuess`) sits right
  under the details header and is the first block of the incident Summary; Home card tooltips carry the chain as text.
  Network facts *Connected to* / *Owner* (`RowItem.OwnerOf` = `EdrInputs.OwnerOf`, from the engine's owner cache).

* **Quiet out of the box (2026-12-19).** A security fix is *Act now* only when its flaw is on the CISA known-exploited
  list (`exploited`); other high/critical fixes are *Update soon* (blue Updates badge "Python packages: N updates
  waiting"). Learned rows (first week) and rows without a repeat for 7 days are closed by themselves (DETECTION.md §13).
  The broad-trust dialog says a folder trust hides malware too and that risky trusts end after 30 unused days.
* **UI audit 10 (2026-12-14).** Security fixes rated *Act now* (`Verdicts.UrgentFixes`) count in Home's traffic light,
  `GetOverall` (tray icon) and a red Updates badge, and get a Home banner (*Install fixes* / *Open Updates*); *Show me*
  opens Updates when no Act-now alert exists. Home cards: `HomePage.CardsToShow` shows at most 3 Act-now cards when
  questions wait, then every question; *Show N more* opens All > Open (`all:open`). Module badges and banners are red only
  for Act now, else the warning colour (`ModuleStatus.AttentionColor`, `Verdicts.Worst`). The incident window docks *Your
  choices* under the tabs. The process chain is *Who started it* everywhere. Updates uses the Settings switches for the
  automatic updates; app rows offer *Don't auto-update* / *Auto-update again* (`Controller.SetAutoSkip`). Raw exception
  text goes to the log only. Message bar and badges use themed `Palette.SnackInfo` / `SnackError` / `OnColorText`.
* **UI audit 11 (2026-12-14).** Every event row's second line is `Story.Of(e).Line` (actor → action → target, full
  paths; `Story.NoActor` when Windows did not record the program; `RowItem.Chain` keeps the short process chain for the
  incident window); the details pane starts with *What happened* (`DetailView.StoryView`) and its technical facts add
  *Rule name* and *MITRE ATT&CK* (`Attack.Of`). Sigma titles always go through `Plain.Title` (pattern map, then
  `Plain.SigmaFallback` by event ID). Home *Suggestions* adds *Your code folder* (`ActionBuilder.CodeFolders`: the
  `DevFolderOf` folder shared by 2+ open alerts' programs or parents; `IsProjectFolder` also accepts a folder with
  `.git`, a solution file or 2+ git repos), dismissed by key `codefolder|<folder>`. *Your trusts* is sorted by
  `AllowHits.GroupOf` and shows *Last used ...* (`AllowHits.UseText`: engine `status.allowHits` or the alerts it hid);
  the header button untrusts user trusts unused for 30 days (`AllowHits.IsUnused`, only after 30 days of tracking).
  Update history rows are deduplicated (`ModelBuilder.DistinctHistory`) and named (`ModelBuilder.AppName`). Remote
  Desktop exposure offers *Limit to my network/VPN...* (`Controller.LimitRdp`, admin verb `limit-rdp`, keep list =
  confirmed sign-in networks + VPN gateways). Settings ▸ Troubleshoot ▸ *Export alerts for a SIEM...* writes JSON lines
  (`Attack.SiemLines`).
* **UI audit 12 (2026-12-14).** *Dismiss* is now *Ignore for now* (tab *Ignored for now*). Home *Suggestions* rows: *Trust* /
  *Ignore for now* / *Don't suggest again*. Risky trusts: `Insights.AcceptRisks` keeps `AllowRisk.Key` (list + entry
  fields, without id/added/hits) per account; the Home banner lists only `Controller.UnacceptedRisky()` and offers *Keep
  them*; trusts sent after *Trust it all* in `ConfirmBroad` or from *Trust this folder* are accepted automatically
  (`_acceptBroad`). *Your week* (Expert) uses `PeriodSummary.Compute(..., isOpen)` (`Controller.IsOpenEvent`: events in
  rows that need you) and shows `TrayModel.NeedsYou.Count` as *left for you, of N recorded* (`Clear.WeekNumbers`). Module
  status is `Clear.PartLine` / `Clear.UpdatesLine` (at most 4 words: *All clear*, *1 needs you*, *9 updates waiting*). Trusted apps mark a flipped, unapplied switch *Changed - press Apply changes*.
* **Clear for everyone (2026-12-19, `Edr.Core\Clear`).** *Simple* (default) / *Expert* (`Preferences.Expert`, Settings ▸
  Just for you ▸ *Show*, `Controller.ModeChanged`): Simple shows 4 tabs (`MainWindow.SimplePages`: Home, **Alerts** = key
  `all`, Updates, Settings; *Open the Trusted list* in Settings), plain button labels (`Clear.Simple`: *Trust* / *Block* /
  *Later* everywhere, also questions; `MainChoices` picks Trust, Block, Later) and hides *Caught by*, *Who started it*
  and technical facts in the details pane. Every details pane and incident header starts with `Ui.ThreeLines`
  (`Clear.ThreeLines`: *What happened* / *Is it dangerous?* Safe, Unsure, Dangerous / *What to do*). One colour rule
  (`Clear.Colour`, `Palette.ForClear`): red = act, yellow = question, blue = update, grey = history; severity no longer
  colours rows. Tab **Later** with a reason pill (`Clear.HistoryReason`: *You chose Later* / *Learned* /
  *Closed by itself*). Home: hero + banners + `WeekCard` (`Clear.WeekLine`); in Simple the needs list is replaced by the
  hero's *Fix it* / *Review N* button, which opens `Views\ReviewWindow` (one item at a time, *N of M*, big buttons, *Skip*,
  `Clear.RepeatHint` after 3 repeats, *All clear*). Home *Suggestions* and *Your code folder* are gone; the learning week is
  one line under the week card (`Clear.LearningLine`, with the end date), never in the hero. Pop-ups (`Clear.Pops` in `App.IsQuiet`): only *Act now* rows, "Was this you?" and engine or
  sensor health; level *All* keeps the old set. No weekly or learning-week toast. Hints and plain lines keep sentences to
  12 words (`ClearUiTests`).

## 2. Code map
| File | Role |
|---|---|
| `Program.cs` | entry point: parses `--show`, `--dev`, `--root`, `--local`, `--selftest`, `--dump`, `--compare`, `--screenshot`, `--toast-title`, `--toast-text`; runs `SelfTest` and exits for `--selftest`; one instance per session (`InstanceNames.For`); crash-restart registration |
| `SelfTest.cs` | `--selftest [--dump <dir>] [--compare <dir>]`: model from the live data or a dump; the build's live self-test gate |
| `App.axaml(.cs)` | tray icon + short menu, tick, notifications wiring, welcome, window management, `--screenshot` |
| `MainWindow.axaml(.cs)` | header + top tabs (Home, Running programs, Malware, Sigma, Network & sign-ins, Updates, Trusted, Settings) with badges, module banners (`ModuleStatus`), the hidden "Everything" page, page host, in-app message bar |
| `Views\ReviewWindow.cs` | review mode: one Home item at a time (`HomePage.CardsToShow` order), `Ui.ThreeLines`, the main three choices with plain labels, *Skip*, *Full details*, then *All clear* |
| `Views\IncidentWindow.cs` | owned, non-modal incident window (one at a time): header (verdict, seen by), tabs Summary / Chain of events (`IncidentChain.Build`) / Technical (every field, decoded command, related alerts) / Timeline (±10 min) / Raw data |
| `Views\ActionBar.cs` | main action buttons (incl. *Scan with VirusTotal* and *Check IP reputation*) + "More actions" menu (narrow allows, Defender scan, location, uninstall, copy) for the details pane and the incident window; the list's right-click menu has every action. *Scan with VirusTotal* / *Check IP reputation* come from `Edr.Core\Lookups` (single row only): VirusTotal target = Defender ASR file > alert program (`file`, SHA256 computed off the UI thread when the alert has none) > known `sha256` (`hash`) > first public http(s) URL in `detail`/`command`/`raw`/`details` (no user info; path only when it holds `[hidden]`; `/gui/search/<url>`) > public `destHost` (`/gui/domain/`); IP = ban / entry / `ip` / `destIp`, public only (`Lookups.IsPublicIp`: not private, loopback, link-local, 0.0.0.0, multicast/broadcast), opening AbuseIPDB `/check/<ip>` and VirusTotal `/gui/ip-address/<ip>`. *Scan with Microsoft Defender* runs `MpCmdRun.exe -Scan -ScanType 3 -File <file>` directly, hidden (`Edr.Core\DefenderFileScan`, never through cmd.exe), and reports the result (exit 0 clean, 2 threat; 10-minute limit) |
| `Theme.axaml` | colors and control styles: cards, hero, tiles, pills, banners; buttons `primary` (flat blue), `ok` / `danger` (tinted), `ghost`, `link`, `small`, `big`; nav buttons; filter chips; list rows. Also linked into FreeEDR-Installer.exe (the setup window) - a change here changes both |
| `Controller.cs` | every action: verdicts (`Flag`, `Allow` variants, `Back`), trusted apps, pause/resume, scan, settings, factory reset, tool update, CVE/app updates, notification activation, audit CSV |
| `Views\HomePage.cs` | hero (*Check this PC*, or *Restart engine* when the engine is down: the engine banner below then offers only *Open engine log*, `HomePage.HeroRestarts`), "Needs you now" cards (`TrayModel.NeedsYou`, max 5: yes/no or *Ignore* (neutral style), *Full incident*, *Help me decide*; every button's accessible name ends with the alert title), week line (`WeekCard`), in Simple mode *Fix it* / *Review N* (review window) instead of the cards, module cards with pause menus (`HomePage.PauseButton`), recommended updates, folded "Health, your week and more" (`Preferences.HomeMoreOpen`, *Pause all detection*) |
| `Views\ListPage.cs` | tabs (chips), part filters, search, virtualized `ListBox` of `RowView`, right-click menu, `DetailView` |
| `Views\DetailView.cs` | header with verdict + why, plain title, "Caught by" tags (incl. `Row.Related`), *Full incident*, `ActionBar` (`ActionBuilder`), the "reviewed 3 times" suggestion, what happened / what to do (`Hints`), key facts, "Technical details" `Expander` (paths, chain, command line, hash, event time) |
| `Views\AllowedPage.cs` | trusted-app switches + allows, flagged, ignored; `ToolPanel` (FreeEDR tools; one-click update only for a tool with signed releases, otherwise the button is off with the reason) |
| `Views\SettingsPage.cs` | per-account notifications and theme; PC settings form (`Form`/`Field`, incl. "Clipboard & network checks": `clipboard.watch`, `network.watch`, advanced `network.update` / `network.lookup`) saved as a change set through `set-config`; backup / import; troubleshoot, records, help, danger zone |
| `Views\Dialogs.cs` | styled confirm / info / prompt dialogs (one at a time: a second request waits and the open one comes to the front; modal to the dashboard when it is shown, topmost otherwise; at most 90 % of the screen high, a long message scrolls), `WelcomeWindow` (one screen, round 7) |
| `Views\Ui.cs` | palette (`ForModule`), factories (`ModuleTag`), `Masonry` (card columns for Settings), `RowItem` (display text of a model row: title, the chain "root › … › parent › program", risky / failed-update notes), `RowView` (one line: tag + title, sub-line, severity + time; updates itself on `DataContextChanged`, no reflection bindings) |
| `Edr.Core\TrayState.cs` (shared with the tests) | inputs, model, overall sentence, per-account files (reviewed, history, hidden apps); refresh on a worker (`RefreshAsync`), published snapshot, short lock for UI edits, ordered background writer |
| `Services\Commands.cs` | UAC requests to FreeEDR-Control.exe (non-blocking), inbox requests, `Shell` (argument-vector launches) |
| `Services\Notifier.cs` | WinRT toasts with buttons, AUMID registration (HKCU), levels, learning week, rate limit + digest, quiet mode, engine-down warning |
| `Services\Preferences.cs` | `preferences.json` (incl. `theme`; a failed save is reported, `SaveError`), `Insights` (review counts, dismissed suggestions) |
| `Services\ClipboardWatch.cs` | the clipboard check (Running programs): own below-normal thread started by `App` (not in `--screenshot`), polls `GetClipboardSequenceNumber` every 250 ms, reads the text once per change (`Native\ClipboardReader`: plain text, 128 KB, private owner formats and FreeEDR's own / Office copies skipped), `ClipboardRules.Inspect` / `Swap` (crypto wallets and IBANs), sends a `clipboard` finding over the pipe; on only while `clipboard.watch` and the engine is alive. Independently, with `clearSecrets` (per account, default on) a copied secret (`SecretScan.InText`) is cleared after 60 s if the clipboard did not change (`Win32.ClearClipboard`). Never touches the UI thread ([engine/DETECTION.md](../engine/DETECTION.md) §11) |
| `Services\WingetCheck.cs` | `winget upgrade` 45 s after start and at the scan times, *Check now*; `Show(id)` = `winget show --id <id> -e` for *Get it from the publisher*; loads the last `winget.txt` (≤ 7 days) at start; parser `Edr.Core\WingetParser` (columns from the header above the dashes, so translated winget output works; wide characters count as two columns; a table it cannot read shows a problem line) |
| `Services\AppUpdater.cs` | FreeEDR's own update check, download, verification and Setup start; phases for the card and the tray menu |
| `Views\UpdatePanel.cs` | Settings > FreeEDR updates card (versions, status, progress, notes, install / skip / check now, automatic check) |
| `Services\UpdateJobs.cs` | the update queue: pip and winget jobs one at a time, hidden, output captured (elevated winget in its own window), states Queued / Running / Done / Failed / Cancelled, an `After` callback checks the result |
| `Services\Locations.cs` | where an update row lives: program path, folder, running PIDs (worker + cache; `Edr.Core\ItemLocation.cs` decides) |
| `ShieldIcon.cs` | the shield drawn at runtime (gradient, glyph per state) |

Everything that decides something lives in Edr.Core and is tested without UI: `ModelBuilder` (lists, grouping, allow and
verdict matching, retired rules, overall sentence), `ActionBuilder` (which actions a selection offers, engine requests,
CVE pip commands), `Hints`, `PeriodSummary`, `Profiles.FindFor`.

### Look (2026-11-06)
Compact and calm: base text 12.5, h1 19 / h2 14.5 / h3 12.5; buttons 30 px (small 26) with medium weight; cards 10 px
radius, 14 px padding; list rows one line high (module tag + title, program ← parent, then severity and time). Button
intents are tinted, not saturated: primary flat blue `#3565C4`, ok = green text on `#1D3A35`, danger = rose text on
`#3A2333`. Module colors: `Palette.ForModule` and severity *High* (`Palette.SevHigh`) are themed (`Mod*` brushes, >= 4.5:1 against their 0x2E tint on rows, selection and hover in both themes, `UiAudit2Tests`); a theme switch rebinds the lists (`ListPage` signature includes the theme). Details pane: header with "Caught by", key facts, `Expander` "Technical
details" (closed). Home groups identical "Was this you?" questions into one line per question (up to 6).
* **UI audit 14 (2026-12-19).** Home lists what needs you in both modes, each card with the same `ActionBuilder.MainChoices`
  buttons (*Trust* / *Block* / *Later*, `Clear.Simple` + `Clear.SimpleTip`), also for "Was this you?" questions
  (`ItWasMe` / `Flag` / `MarkReviewed`). Pop-ups go through `Edr.Core\PopGate` (key = part, title, program, parent;
  same key in 24 h = silent update with *(xN)*; more than 5 a day = summary); red and question pop-ups carry
  `PopGate.Buttons` (`trust|` / `block|` / `later|` / `me|` / `no|`, untrusted links fall back to *open*). `Row.LaterBefore`
  (`ModelBuilder.LaterBefore`): a repeat after *Later* is yellow and does not pop, unless the new members rank higher. The
  details pane shows two lines (*What happened*, *Do*) under a danger pill; *Step by step*, *Why it matters* and *More
  advice* sit in a closed *More about this*. Settings ▸ Just for you has 6 rows (Show, Notify me about, Quiet while
  these run, Theme, Auto-install security fixes, Trusted); Size, clipboard, AI provider and app auto-update moved to
  *More for you* under *Advanced settings*. `MainWindow.NavKeyFor` keeps Settings highlighted while Trusted is open in
  Simple. The welcome says how many apps are trusted (`Clear.WelcomeTrustLine`), not their names.
* **UI audit 15 (2026-12-19).** Open ports and other setup findings (`Verdicts.IsSetupFinding`, blade `exposure`) are
  *Check* (yellow), never *Act now*, and are not counted as threats; the hero then says *N things to check*
  (`Clear.CheckTitle`). Their buttons are Trust = `KeepOpen` (*Keep port N open*: marks reviewed and stores
  `keep:<exposure key>` in `reviewed.txt`, `ModelBuilder.IsKeptOpen`, so it holds until the setup and therefore the key
  changes) / Block = `LimitRdp` or `CloseDoor` / Later; *Close port* stays under More options. Subtitle: `Clear.Reach`.
  Simple Home: no Pause buttons (a paused part keeps *Resume*), no Updates card, no *Your week*, no *Pause all
  detection*; the sensors card is one line (`Clear.SensorsLine`). **Text never sticks out of its frame and is never cut
  off:** no `TextTrimming` in the tray; a text next to something else sits in a `Grid` (`Ui.DotLine`) or `WrapPanel`,
  never in a horizontal `StackPanel`. `Services\LayoutAudit` checks every visible `TextBlock` (collapsed lines, wider or taller
  than its box, outside the nearest framed `Border` / `ContentPresenter` / window) in `--screenshot` mode, on every page in
  Simple and Expert, at 1360x880 and at the minimum size, plus the incident tabs and the welcome, with every `Expander`
  opened; it writes `layout-problems.txt`. `tests\02-Unit` runs it on two fixtures and fails on any line.

## 3. Notifications (`Notifier`)
* Native Windows toasts (`ToastNotificationManager`, AUMID `FreeEDR.Tray` registered per user with the shield icon).
  Title `Plain.Title` ("Act now: " for critical, "Was this you? " for pinned), body one sentence (`Hints.What`).
  Buttons (`PopGate.Buttons`): pinned: *Trust* (`me|<id>`), *Block* (`no|<id>`: navigates and runs `Flag`), *Later*
  (`later|<id>`); Act now: *Trust* (`trust|<id>`: `Allow`), *Block* (`block|<id>`: `Flag`), *Later*; others: *Open* (`open|<id>`); system: *Open* (`page|home`). A click on the toast (`open|<id>`) navigates to the
  alert's part with it selected and opens its incident window (`Controller.RowOfEvent`). `review|` and `explain|` are
  still accepted from older toasts.
  Critical alerts use the reminder scenario.
* Levels (Settings, per account): critical / important (default) / all. Critical and important pop up only `Clear.Pops`
  items: *Act now* alerts, "Was this you?" and engine or sensor health. All also pops up medium alerts, bans and scans.
* Learning week (7 days from `installedAt`): only critical detections and "Was this you?"; what was learned is counted in
  Home's week line. No wrap-up toast.
* `PopGate`: the same alert (part, title, program, parent) pops once per 24 h, repeats replace it silently with
  *(xN)*; more than 5 pop-ups a day go into the digest. Rate limit: 3 per 60 s, the rest as one digest after a minute. Quiet mode: queued while a `quietProcesses` program runs,
  one summary afterwards. Engine-down warning once (heartbeat > 90 s). No notifications for events read at start-up.

## 4. Insights
* Marking an alert reviewed counts it per group (`blade|title|process|parent`; Sigma: title + parent). From the third
  time FreeEDR suggests allowing it (the details pane and review mode); *Don't suggest again* dismisses the suggestion; *Ignore for now* (Home) marks the alert reviewed.
* Weekly summary: Home's week line (`Clear.WeekLine`: threats = red rows only, normal things kept quiet, updates
  installed) and, in Expert under *More*, *Your week* (`PeriodSummary`: alerts, bans, failed sign-ins, scans, the three most frequent alerts).

## 5. Development modes
* `FreeEDR-Tray.exe --selftest [--dump <dir>] [--compare <dir>]`: builds the model from the live data (or a dump), prints a
  summary; used by the build's live self-test.
* `--dev --root <dir> --local <dir> --screenshot <dir>`: renders every tab page and "Everything" (`activity.png`), the
  incident window's five tabs for the first needs-you item (`incident-0..4.png`), Home / Running programs / Intrusion
  Detection again at the minimum window size (`*-min.png`), and the welcome to PNG and exits (design checks
  against fixture data, e.g. `src\Edr.Core.Tests\Fixtures\synthetic-a\inputs`).

## 6. Avalonia / AOT rules (bugs that already happened)
* A subclass of `Border` is not styled by `Border.x` selectors unless it overrides `StyleKeyOverride => typeof(Border)`.
* Recycled list containers keep their control: update row visuals in `OnDataContextChanged`, not at template build time.
* `Bitmap.Save(path)` without encoder options is obsolete (warning = error): pass `PngBitmapEncoderOptions.Default`.
* A theme shared by two programs is linked (`<AvaloniaXaml Include="..\Edr.Tray\Theme.axaml" Link="Theme.axaml" />`) and
  included as `avares://<AssemblyName>/Theme.axaml`.
* `TextBlock` with `NoWrap` still shows embedded newlines: collapse whitespace (`ModelBuilder.Short`) for one-line text.
* A control can have only one parent. A view rebuilt on every visit or refresh (a `ListTab.Custom` builder) must create
  its controls each time, never add a control kept in a field (the Trusted apps tab crashed the tray on its second build).
  `--screenshot` opens every page and tab twice (`MainWindow.ExerciseAllViews`); it never exits if a view throws.
* More: [reference/POWERSHELL_PITFALLS.md](../reference/POWERSHELL_PITFALLS.md).
