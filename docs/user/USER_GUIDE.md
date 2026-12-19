# FreeEDR user guide

Read for: end users, and agents changing anything the user sees (tray menu, dashboard pages and actions, notifications, trusted apps, user docs).

How to use the dashboard, trusted apps, games, Defender settings, troubleshooting and known limits.
Installing: [README](../../README.md#install) and §0 below. Uninstalling: [install/UNINSTALL.md](../install/UNINSTALL.md).

FreeEDR **detects and explains; it never stops, deletes or quarantines anything**. Microsoft Defender stays your
antivirus. The one part that acts is **Wail2Ban**: it blocks computers that keep failing to sign in over the network
(Remote Desktop, file sharing) in Windows Firewall, for a while. You can switch Wail2Ban to report-only.

## 0. Installing and upgrading
* Run `FreeEDR-Setup.exe` and approve the administrator prompt. A FreeEDR window (the dashboard's look) shows what will
  happen, then every step and the result. You can untick the desktop icon. If Sysmon is already installed with someone
  else's configuration, tick that FreeEDR may replace it (the old one is saved and put back when you uninstall).
* When FreeEDR is already installed, choose:
  * **Upgrade, keep everything** - settings, trusts, trusted apps, flags, bans, events, logs and the event archive
    stay; only the programs change. A failed upgrade puts the previous version back by itself.
  * **Clean install, start fresh** - erases all of that (and every account's ignored/history lists, and the learning
    week starts again), then installs as new. The record of your Windows settings from before FreeEDR is kept, so
    uninstalling still restores them.
* The tools come inside Setup; only Sysmon is downloaded from Microsoft when it is not installed. Later, FreeEDR
  downloads only updates (FreeEDR updates and tool updates you start, Sigma rules and the malware hash list during scans).
* Setup never quietly installs an **older** FreeEDR over a newer one: it asks first (default: No).

### Updating FreeEDR
* **Settings > FreeEDR updates** shows your version, the latest release and when FreeEDR last looked. FreeEDR checks
  once a day in the background (untick *Check for new versions automatically* to stop that; *Check now* always works).
  A new version shows one notification and an entry in the tray menu; nothing is downloaded until you say so.
* **Download and install** shows what is new (every version since yours, when you skipped some) and asks first. The
  dashboard downloads the small update package (the bundled third-party tools stay as they are unless the new version
  needs a different one, which Setup then fetches and checks). The download runs in the background with a progress bar
  (*Stop download* keeps what was fetched; the next try continues). FreeEDR starts Setup only when the file matches the
  SHA256 fingerprint GitHub publishes and is digitally signed by the same publisher as your FreeEDR (the full
  publisher identity, not just its name). A FreeEDR without a digital signature installs an update only when it carries
  FreeEDR's own update signature; otherwise the card says so and *Release page* lets you download it yourself. Then Windows asks for administrator
  approval and Setup shows each step. Your settings stay; detection pauses for about a minute; if the new version does
  not pass its checks or Setup stops with an error, the previous one comes back by itself and the dashboard reopens
  with a note. The PC is never restarted. The downloaded installer is deleted once that version is installed.
* If the PC restarts (or loses power) while Setup runs, the dashboard says **The last update did not finish** and offers
  the same version again: running Setup again finishes the update, or puts the previous version back from its backup.
* **Skip this version** stops reminders for that version (a later one is offered as usual). Offline, or GitHub not
  reachable: nothing happens, FreeEDR tries again later.
* After an update, a notification offers **What's new** (all versions since the one you had); *What's new in my
  version* on the same card shows it again.

## 1. The shield in the notification area
* **Green ✓** protected, nothing to review · **Amber !** something needs review or the last scan had problems ·
  **Grey II** something is paused · **Red X** protection is off or broken (engine stopped, Sysmon not working).
* **Click**: open the dashboard. **Right-click** (short menu): the status line, *Open FreeEDR*, *Check this PC*,
  *Pause pop-ups for 1 hour* (they wait and come as one summary; *show them again* ends it early), *Update available*
  when there is one, and *Quit FreeEDR tray...* (asks first: pop-ups, "Was this you?" questions and the clipboard check stop until the
  next sign-in or until you open FreeEDR from the Start menu; the engine keeps detecting). Pausing detection itself is on Home ▸ More.

## 2. The dashboard
**Simple** mode (the default) has 4 tabs: **Home · Alerts · Updates · Settings**. **Expert** mode (Settings ▸ Just for
you ▸ *Show*) adds **Running programs · Malware · Windows log check · Network & sign-ins · Trusted** and all technical
details; in Simple mode *Open the Trusted list* is in Settings. One colour rule everywhere: **red** = act now, **yellow**
= a question for you, **blue** = an update, **grey** = history. Every part has the same four lists: **Open** (what needs
you first), **History** (closed alerts, each with its reason: *You ignored*, *Learned* or *Closed by itself*; one comes back
to Open if it happens again), **Trusted** (select one and press *Untrust*) and **Blocked**. **Alerts** shows the same
lists for every part together, plus **Messages** (FreeEDR's own: scans, health, audit trail).
* Every alert starts with three lines: **What happened**, **Is it dangerous?** (Safe, Unsure or Dangerous) and **What to
  do**. Normal alerts have three big buttons: **Trust**, **Block** and **Later** (Home, pop-ups, questions and review mode use the same three); the rest is
  under *More options* (Expert mode shows the exact trust names).
* Home shows one coloured light, one sentence and one button. With several items, **Review N** goes through them one at
  a time (*2 of 5*), then says **All clear**. Below it: *This week: N threats, N normal things kept quiet, N updates
  installed*.

**The same few words everywhere:**

| Word | What it does | Undo |
|---|---|---|
| **Later** | Hides this one alert (or update). If it happens again, it comes back in yellow (red only if it got worse). | *Show again* |
| **Trust** | Never alert on this again (a program, an app, a folder, a signer, an IP, a network, a domain, or a rule for a program). Listed under *Trusted*. | *Untrust* |
| **Block** | Keeps it on record as a real threat (nothing is stopped). | *Unblock* |
| **Block IP** | Blocks an address in Windows Firewall. | *Unblock* |

Only Microsoft Defender's own exclusions say *Trust in Defender*. The bell at the
top right keeps the last 40 messages from the bar at the bottom (a red number means some were problems); messages close
by themselves (errors after 15 seconds).
FreeEDR also watches itself: every part has its own check (is the sensor still reporting, is the service set to start,
are failed sign-ins still recorded, is Defender on, did the scans run, were FreeEDR's programs or settings changed). If
one fails, by accident or because someone switched it off, you get an alert naming the part and Home says so until it
works again. FreeEDR also tells you when its engine was stopped and for how long.

Every alert has a plain-English title (the rule name is in the details), a part tag (RUNNING PROGRAMS, MALWARE,
DEFENDER, START-UP CHECK, WINDOWS LOG CHECK, NETWORK & SIGN-INS; shown on Home, in All and in the details, not repeated on
every line of a part's own tab) and **one coloured badge** that says how urgent it is: **Act now** (red: needs you and
high or critical), **Check** (yellow: needs you but less serious, or a *Was this you?* question shown as **Was this
you?**), **FYI** (blue: probably fine or just information). Behind the badge is FreeEDR's verdict:
* **Needs you**: critical, a "Was this you?" question, or unusual for this PC (no trusted signature, not seen before).
* **Probably fine**: done by software with a valid digital signature (for a PowerShell or other Windows tool: the program
  that started it), or seen many times the same way (5 times for medium, 20 for high).
* **Info**: low importance or Microsoft Defender audit notes; nothing to do.
The same incident reported by two parts (for example Running programs and the Sigma log scan, or a sign-in reported by
Network & sign-ins and Sigma) is one row, marked *seen by Running programs + Sigma*.

* **Home**
  * **A traffic light** at the top: green **All good**, yellow **N things to check** or red **Act now: N things**, with
    one plain sentence and one button: **Show me** (opens the most important item with everything you can do), or
    **Check this PC** when all is good (the full check: malware list, start-up check, Windows log check,
    vulnerability scan).
  * **Needs you now**: at most 5 cards, each in plain words with *why it is here*. *Was this you?* questions (sign-ins from
    the internet, cleared logs, new users/admins, Defender tampering) offer *Yes, it was me* / *No, it wasn't me* (internet
    sign-in: *No - block this IP*); other cards offer *Later* (with *Undo*) and **Help me decide** (asks your AI chat, see
    §4). Every card has **Full incident** (the incident window). At most three buttons per card.
  * The learning-week banner and suggestions when there are any.
  * A folded **More**: one card per part with its state (*On - all clear*, *On - 2 need
    you*, *Paused until 14:00*, *Engine stopped*) and **Pause ▸ / Resume**, recommended updates, sensors, weekly
    numbers and *Pause all detection*.
* **Running programs, Malware, Windows log check**: a banner with the part's state and **Pause ▸ / Resume** (pausing affects everything
  in that part), then tabs *Open* (needs you and probably fine) · *Info only* · *Blocked* (Malware: also what Microsoft
  Defender blocked) · *Trusted*. Search on the right. Identical alerts are grouped (×N); acting on the
  row acts on all of them. Every row's second line says **program → did what → on what** with full paths (for example
  `C:\Tools\app.exe → connected to → 198.51.100.7:443`); when Windows did not record the program it says so. Log-check
  alerts have a plain title (the rule's name is under *Technical details*, with its MITRE ATT&CK technique). The same
  alert repeating more than 20 times a day is recorded once an hour with a count, and the log check reports the same
  activity once a week, and not again for an event the live check already showed. A program that writes the same start-up
  entry again is not reported again. Alerts with no repeat for 7 days close by themselves. Sign-ins: one *Yes, it was me*
  covers that account from the same network (/24, or nearby addresses of the same internet provider) for 30 days,
  sign-ins through your VPN gateway and accounts locked by wrong passwords typed at this PC are only for your information.
  Select rows: the **details pane** shows *What
  happened* (program, did, on), the verdict and why, *Caught by*, **Open full
  incident**, the main buttons, *More options* (other ways to trust, Defender scan, VirusTotal, file location, copy), *What
  happened*, *What to do* and a folded *Technical details*. Double-click a row to open the incident.
* **Incident window** (*Full incident*, or double-click): tabs **Summary** (what happened, who did it, what
  it tried to do, did it work - FreeEDR detects only, and what blocking mode would do later -, what to do, your choices,
  *Help me decide*), **Chain of events** (top to bottom: which program started which, with process IDs, the command
  it ran - decoded when hidden in Base64 -, the file, registry value, network address and port it touched, the goal and
  the outcome), **Technical** (every recorded field, alerts from other parts about the same thing), **Timeline**
  (everything FreeEDR recorded 10 minutes before and after) and **Raw data**.
* **Clipboard check** (in Running programs): while you copy and paste, FreeEDR looks at copied text in the background and
  warns when it is a command that fake "I am not a robot" / CAPTCHA pages ask you to paste into Win+R or PowerShell, a
  one-liner that downloads and runs something, a hidden or encoded PowerShell command, or when a crypto-wallet address you
  copied is swapped for another one by a hidden program. Do not paste such text. Nothing is blocked or cleared, the text
  never leaves the PC (the alert keeps a short excerpt with passwords hidden), and password managers' private copies are
  skipped. *Trust this text from <program>* stops one kind of warning for one program.
* **Network & sign-ins** has two views at the top: **Incoming network traffic** (password guessing over Remote Desktop,
  file sharing, SSH and SQL Server, sign-ins from the internet, accounts locked by wrong passwords, open ports; switch
  *Block password guessers*, on by default) and **Outgoing network traffic** (connections from this PC to servers on
  threat lists, VPN gateways; switch *Block bad servers*, off by default). An address that guessed wrong 3 or more times
  in 24 hours and then signed in, and many addresses guessing one account (10 from 5 addresses in an hour, or 20 from
  10 in a day), are *Act now*. Details (Wail2Ban, open doors and the network check): *Sign-ins, network & open doors* (wrong passwords
  per address, successful sign-ins from the internet, warnings like "Remote Desktop is open to other networks (port
  3389)" (yellow: check it, not a threat) - **Trust** keeps it open and stops warning until the setup changes, *Later* hides it for now; **Block** (for Remote Desktop: limit to my network/VPN) keeps it working
  from your own network, your VPN gateways and the networks you said were you, and blocks the rest of the internet (undo
  in Settings ▸ *Closed ports*); *Close port ...* first explains in plain words what would stop
  working (for example reaching this PC with Remote Desktop, or other devices opening its shared folders) and, after you
  confirm, blocks the port in Windows Firewall on every network; *Open it again* is in Settings ▸ Wail2Ban ▸ *Closed
  ports* -, connections to addresses and look-ups of domains on
  public threat lists (botnet servers, hijacked networks, malware and phishing sites), and every VPN / IPsec tunnel this
  PC opens - Check Point Office Mode, Cisco, Fortinet, GlobalProtect, WireGuard, Windows VPN - with its gateway address and
  who owns it (company or internet provider, country), flagged when the gateway is on a threat list), *Blocked*,
  *Trusted* (trusted addresses and domains; *Trust ...* on a network alert adds one). Top right: the mode and **Turn blocking off / Turn
  blocking on**. An internet IPv6 attacker is counted and blocked by its whole network (shown as `.../64`), because it
  can change its address at will. Wail2Ban blocks at most 2,000 addresses at once; past that it reports new attackers
  and tells you the list is full.
* **Updates**: *App updates* (winget, listed right after start and after every check; right-click or *Update now*
  asks first, then opens one winget window per app; **Update all apps**; **Check apps**; before the first check it says
  the apps were not checked yet), *Security fixes* (Python packages with a known hole and a fix; red only when criminals
  already use that hole, per the US CISA list, otherwise a calm "update soon"; both lists show
  their count, and the tab opens on the one that has something waiting), *Updated*, *Hidden*, and **Tools** (Hayabusa, YARA,
  OSV-Scanner, Velociraptor: version and whether a newer one exists. *Update to x.y* works for a tool whose releases are
  digitally signed by its publisher (Velociraptor): the download must carry that signature and match the SHA256
  fingerprint GitHub publishes, and the old version is kept if the new one does not start. Hayabusa, YARA and OSV-Scanner
  do not sign their releases, so FreeEDR does not install them from GitHub: checked versions come with FreeEDR updates).
* **Trusted**: *Apps* (§3), *Your trusts* (everything you trusted, also IPs, grouped by app or program, each with
  *Last used ...*), *Blocked*, *Later* (updates). *Untrust* makes FreeEDR report it again. When some of your trusts
  hid nothing for 30 days, a button at the top untrusts them in one go (fewer trusts = fewer blind spots).
* **Settings** (§6).

### What FreeEDR checks that was already on the PC
Every full check (twice a day and *Check this PC*; the first one runs 5 minutes after installing) includes a
**start-up check**: running programs, start-up entries (Run/RunOnce for every account, Startup folders, Winlogon,
debugger hijacks), services and scheduled tasks. Each program outside Windows' own folder is compared with the malware
hash list; unsigned ones are also scanned with YARA (in the sandbox, at most 40 new files per check). Start-up entries
that run hidden PowerShell, scripts from the web, or programs from Temp/Public folders are reported, and so are unsigned
programs that start automatically from a user folder. Findings appear under **Malware** with the tag START-UP CHECK,
once each. The first Sigma log scan looks back **30 days** instead of 2, so traces from before FreeEDR are found too.
### Actions (buttons and right-click menu)
* **Block**: records your verdict (moves to *Blocked*). Nothing is stopped: use **Scan with
  Microsoft Defender** (Defender scans that file in the background, for up to 10 minutes, and the result is shown at the
  bottom of the dashboard; Defender removes what it finds) and **Scan with VirusTotal**.
* **Scan with VirusTotal** (a button and in the right-click menu, one alert at a time): opens VirusTotal in your browser
  for what the alert is about, picked in this order: the file (by its SHA256 fingerprint, so only the fingerprint
  leaves the PC and the file is never uploaded; if VirusTotal has never seen it, its page lets you upload it yourself),
  the file's fingerprint when the file is gone, a public web address in the command line (sign-in details and hidden
  keys are left out), or the web site a program connected to. Not offered when there is nothing VirusTotal can check, or
  when the address is on your own network.
* **Check IP reputation** (Network & sign-ins sign-ins and bans, and alerts with a remote address; one at a time):
  opens two tabs, **AbuseIPDB** (abuse reports from other victims, the network owner / ISP, usage type, country and
  city) and **VirusTotal** (security vendors' verdicts, the network owner and country). Only public internet
  addresses get it: home-network, loopback and multicast addresses are not known to these services.
* **Ban IP** (Wail2Ban): a permanent firewall block until you unban it. When Wail2Ban is report-only the ban is only
  recorded; it becomes a permanent block as soon as you turn blocking on.
* **Trust this chain** (Running programs): no more alerts for exactly what you saw, for example *claude › pwsh ›
  calc* for this rule; any version of these programs, but not Claude or PowerShell doing anything else. On the Windows
  log check page **Trust X for this rule** does the same for a log rule. Broader choices are under *More options*:
  *Trust X for this rule* (from any program), *Trust X...* (every rule), *Trust all X starts...*, *Trust whole app X...*,
  *Trust signer …* (refused for Microsoft Windows / Microsoft Corporation), *Trust X everywhere...*, *Trust folder...*,
  *Trust network a.b.c.0/24*, *Trust this rule everywhere...*. Each broad one first shows a short warning (what it hides,
  why that is risky) and offers *Trust this chain* instead. Trusts of Microsoft Store programs keep working after the
  app updates (the package version is a wildcard).
* **Risky trusts**: a trust that hides every alert of a Windows tool (rundll32, PowerShell, cmd, ...) or of an unsigned
  program in your own folders, a log rule for every program, or a log rule for PowerShell whatever starts it, is marked
  **Risky** with the reason. Home shows them with *Show*, *Keep them* (you made them on purpose: Home stops warning,
  they stay marked Risky under Trusted) and *Untrust all*. A trust you chose after the risk warning, or from *Trust this
  folder*, is kept without asking again.
* An alert you closed 3 times, or that came back 3 times, suggests *Trust* in review mode and the details pane;
  *Don't suggest again* stops the suggestion. Home's week card counts only what is still left for you
  (the same items Home lists); during the first week it also says until when only critical alerts pop up. A part with nothing that needs you says *All clear*. A
  trusted-app switch you flipped but did not apply is marked *Changed - press Apply changes*.
* Every trust, block and *Later* shows **Undo** in the message at the bottom for a few seconds.
* **Trust app: …**: shown when a trusted-app profile that is off covers the alert.
* **Later / Show again**: hides or shows an alert without trusting anything. *Later* and *Yes, it was me* show
  an **Undo** button in the message at the bottom for 10 seconds; the message stays while the mouse is on it or keyboard
  focus is in it.
* **Update now** (CVE: `pip install --upgrade <package>>=<fixed>` with the Python that has the package, a Store Python
  through the `py` launcher; a library bundled inside pip is fixed by updating pip; apps: `winget upgrade`), **Fix all
  security holes**, **Update all apps**, **Read the advisory** (NVD or OSV page). Updates run one after the other in the
  background; the panel at the top of *Updates* shows each one (waiting, running, worked, failed with the reason)
  and *Show what is happening* shows the full output. FreeEDR checks the installed version afterwards: only a real fix
  moves to *Updated*; a failed one stays in the list with "Last update failed" and why. **Auto-install security fixes**
  and **Auto-update apps** (switches on the page, and Settings > Automatic updates) do this by themselves. To keep one
  app from updating by itself: the app > *More options* > *Don't auto-update* (*Auto-update again* undoes it).
* Technical words in the details pane (PID, hash, IP address, CVE, path, winget...) have a small ⓘ: point at it or click
  it for a one-line explanation.
* Every alert has at most **three main buttons**: *Was this you?* questions: *Yes, it was me* / *No, it wasn't me* /
  *Help me decide*; open ports: *Trust* (keep it open) / *Block* (Remote Desktop: limit to my network/VPN; other
  ports: close it) / *Later*, *Close port ...* under More options; other alerts: *Later* /
  *Trust ...* / *Help me decide*. Every other choice is under **More options** and in the right-click menu.
* Every app update and security fix shows **where it is** on a third line: the app's full program path (for a security
  fix, the Python program it belongs to) and, while it runs, its process IDs (PID). The details pane lists the program,
  the folder and "Running now" in full (select and copy). Right-click: **Open file location** opens File Explorer with
  the program selected; **Open the package folder** (security fixes) and **About this app** (app updates: publisher,
  what it is, its install folder, its web page).
* **When an app update fails**, FreeEDR reads winget's result and says why, the app's line shows "Last update failed",
  and its first button becomes the fix: **Update as administrator** (the update needs administrator rights, e.g. WSL),
  **Get it from the publisher** (winget offers the new version only as a different kind of installer than the one on
  your PC, e.g. PowerShell or Epic Online Services: FreeEDR opens the publisher's download page in your browser, and
  asks to do so right after such an update fails), or **Install the new version** after **Uninstall** (another version
  is already installed). *Update all apps* leaves those out until fixed; every other app updates through winget as usual.
* **Uninstall...** (right-click an app or a Python package under *Updates*, or *More options*): FreeEDR looks up
  where that app is really installed and sends you to the right place, after one question that shows where and what
  runs. Classic programs: their own uninstaller (it may ask for administrator approval and its own questions), or
  *Open Programs and Features* instead. Microsoft Store apps: the app's own page in Settings (select *Uninstall* there).
  Windows parts: *Turn Windows features on or off* or *Settings > System > Optional features*. Python packages:
  `python -m pip uninstall <package>` in a window, where pip asks Y/n first (pip, setuptools and wheel are never
  offered). Anything FreeEDR cannot place opens *Settings > Apps > Installed apps*. FreeEDR itself removes nothing.
  The update list is checked again 5 minutes later.
* **Open file location**, **Copy details**.
* Changes that need administrator rights (trust, flag, ban, pause, settings, restart) go straight to one Windows
  administrator (UAC) prompt; several steps are sent together. They take effect within a few seconds. Resume and Scan now need no prompt.
  After the UAC prompt FreeEDR shows the whole change in its own window (it scrolls when the change is long); only
  **Yes** carries it out, and Enter, Esc or closing the window mean No. The dashboard waits for the real result: if it
  takes longer than 2 minutes (the window is still open, or a tool download is running) it says so and keeps waiting.
  If FreeEDR could not confirm a change in time, the message says it may still be carried out - check the lists before
  you repeat it. *Scan now* says why when no scan starts (detection paused, or a scan started less than 2 minutes ago).
* Trusts hide alerts about what a program **does**. A program that is a known piece of malware (malware hash list) or
  matches a YARA rule is still reported, also when it was started by a program you trusted (*Trust all X
  starts*); only trusting that malware hash or YARA finding itself silences it.
* **Never trust `pwsh.exe` / `powershell.exe` itself for all rules**: that hides every PowerShell attack.

## 3. Trusted apps (no alerts for apps you trust)
Trusted ▸ *Trusted apps*. The one-screen welcome at the first start ("You're protected") turns on only FreeEDR's own
tested trusted apps that are installed on this PC, and each only when its programs carry the maker's real signature;
nothing else is trusted automatically (an app that might already be tampered with on an infected PC is never trusted
just because it is installed). Switch an app on or off, **Apply changes** (enabled once a
switch differs from what is applied; one confirmation, one administrator prompt). Each app's trusts are listed under *Your trusts* as *Trusted app: <name>*.

| App | What is no longer reported | Default |
|---|---|---|
| Claude Code (Anthropic) | Its PowerShell tool (2 real-time + 3 event-log rules) when claude.exe signed by Anthropic, PBC started it (up to 3 levels up), or the command line is Claude Code's own launcher (exact text, also under the Microsoft Store PowerShell). A command FreeEDR saw Claude Code start is not reported again by the event-log scan | on |
| ChatGPT / Codex (OpenAI) | PowerShell started by ChatGPT.exe / codex.exe signed by OpenAI OpCo, LLC | on |
| Antigravity (Google Gemini AI IDE) | PowerShell started from its install folder, and its agent's calls to its own local service (127.0.0.1) (not signed, so only its folder ties the allow) | off |
| PowerShell 7 from the Microsoft Store | The event-log rule that takes PowerShell in Windows' protected app folder for a system program in the wrong place | on |
| Visual Studio Build Tools (vcpkg shell) | The developer shell script loading `*vcpkg-init.cmd*` | on |
| Microsoft OneDrive | Everything from its install and per-user folders and OneDriveSetup in Downloads (per-user copies only when signed by Microsoft) | on |
| Microsoft Office updates | Click-to-Run and the scheduled tasks it creates | on |
| Google Drive | Everything from `C:\Program Files\Google\Drive File Stream` | on |
| Razer | Everything from the Razer install folders | on |
| Software installers | One-time `RunOnce` start-up entries | off (malware can use RunOnce too) |
| OEM Motherboard Boot Binary (wpbbin.exe) | The UEFI platform binary started at boot by smss.exe | on |
| Microsoft Edge & WebView | RunOnce cleanup entries during browser updates | on |
| Zoom Workplace | Temporary web meeting launcher run from Downloads | on |
| Microsoft Teams | Updates, audio/video helpers and background processes | on |
| Slack | Desktop app, updater and background helpers (signed by Slack Technologies) | on |
| Cisco Webex | Webex meeting launcher, collaboration host and updates | on |
| Visual Studio Code (Microsoft) | Editor, terminal shell launches, internal git/node workers and updates | on |
| Git for Windows | Git commands (git, bash, sh) and developer helper scripts | on |
| Microsoft developer tools (.NET SDK, MSBuild) | MSBuild going online (NuGet, build servers) and the one-time start-up entry of the .NET SDK and PowerShell installers; only copies signed by Microsoft | on |
| Docker Desktop | Docker backend, virtualization services and helper PowerShell scripts | on |
| Google Chrome | Chrome browser and background GoogleUpdate tasks | on |
| Dropbox | Sync client and updater (signed by Dropbox, Inc.) | on |
| KeyPulse | KeyPulse starting with Windows from `%LOCALAPPDATA%\Programs\KeyPulse` (it is not signed, so only its folder ties the trust; critical alerts still show) | on |
| FreeSnip | FreeSnip from `C:\Program Files\FreeSnip` and its start-up entry pointing there | on |

"On" is applied once by the installer, only for apps found on the PC; after that only you change it.

## 4. Notifications
* Native Windows notifications: a plain title ("Act now: ..." for critical, "Was this you? ..." for questions) and one
  plain sentence. *Was this you?* questions have **Yes, it was me** and **No, it wasn't me** (*No - ban this IP* for an
  internet sign-in); every other alert has **Open**. Clicking a notification opens FreeEDR on that alert's part with the
  alert selected and its incident window open, with every choice you know from the dashboard.
* **Help me decide** (alert details, the incident window, Home cards and the right-click menu). One click opens your AI chat
  (*Settings ▸ Just for you ▸ AI provider*: Google Gemini (free, default), Claude, ChatGPT or Microsoft Copilot) and
  sends it the whole story of the alert: every field, the chain of programs, related events, the address and what else
  came from it, every program with its full path and process ID (PID). Personal details are hidden first but nothing
  else is cut: your own folders become %USERPROFILE%, %APPDATA%, %LOCALAPPDATA% or %TEMP% (for example
  %USERPROFILE%\Desktop\test.exe), another account's profile folder becomes <user-2>, your account and PC name, other
  accounts and e-mail addresses become placeholders, secrets are removed, and public IP addresses are partly hidden
  (203.0.113.77 becomes X.X.113.77; two addresses that would look the same keep other parts, for example X.18.X.77, so
  they always stay different; private / LAN addresses stay as they are). The question tells the AI what the placeholders
  mean. It
  also asks for one simple picture of the whole story (programs with process ID and full path, files, settings, network
  connections with address, port and direction). FreeEDR waits until the page has loaded, clicks into the message box
  itself if needed, pastes the question and presses Enter - also when the site turns a long question into an attached
  file. Leave the browser in front for a moment. If you are signed out, the page does not load within a minute or you
  switch windows, nothing is typed, the message says which, and the question stays on the clipboard (Ctrl+V, Enter).
* **Settings ▸ Notify me about** (this account only): *Critical only* · *Important (recommended)* (default: only *Act
  now* alerts and "Was this you?" questions) · *All alerts* (also medium alerts, bans and every scan result). Engine and
  sensor problems always notify. Everything else waits in the app.
* **Learning week**: for 7 days after the install only critical alerts (and "Was this you?") notify, and what signed
  programs normally do is learned and kept quiet; Home's week line counts it.
* Bursts: at most 3 per minute; the rest arrive as one "N more alerts" notification.
* **Quiet mode**: while a program from *Settings ▸ Just for you ▸ Quiet while these run* runs (default: Fortnite),
  notifications wait; you get one summary afterwards. Each account has its own list (no administrator prompt).

## 5. Games (Fortnite / Epic / Easy Anti-Cheat)
* Sysmon ignores everything under Epic Games, Easy Anti-Cheat, BattlEye, the Epic launcher, FortniteGame and the FreeEDR
  folder: no logging overhead, no anti-cheat false alarms. Include-only rules keep CPU and disk use near zero.
* Fortnite, the Epic launcher and Easy Anti-Cheat are pre-allowed through Defender Controlled folder access.

## 6. Settings
Every setting has an ⓘ button: point at it, or tab to it and press Enter or Space, for a plain explanation (Esc closes
it). Esc in the search box (or the quiet-program box) clears it; Esc never leaves Settings by itself. A **Default** link appears next to a value that differs from FreeEDR's out-of-the-box value; a value that is not
valid gets a short message under the field (screen readers read it out), the save bar names the fields to fix, and
**Save** stays off until they are fixed. Settings reopens where you left it.

Settings shows only what most people need: **Just for you**, **Automatic updates** and, after you closed a port from an
alert, **Closed ports**. Everything else is under a folded **Advanced settings** (it opens by itself while you search,
or while a change is not saved yet).

**Just for you** (your account only, applies at once): *Notify me about* (critical / important (default) / all alerts;
during the first 7 days only critical alerts notify), *Quiet while these run* (one chip per program: type a name and press
Enter or **Add**, pick a running app, or take a *Running games* suggestion; ✕ removes one; spaces belong to the name,
* matches anything; default: Fortnite), *Size* (*Normal*, the default, *Compact* for smaller text, or *Large*), *Theme* (Same as
Windows (default), Dark, Light) and *AI provider*. **Reset my preferences** puts all of these back to their
defaults (it says which first) and changes nothing else.

**PC settings** (everyone on this PC): change them; a bar pinned to the bottom of the window then shows how many settings
changed, with **Discard changes** (Esc) and **Save settings** (Ctrl+S; one administrator prompt; only the values you
changed are sent). If the settings are changed elsewhere while you edit (a reset, an import, the switch on the Network
page), the page shows the new values, keeps your own edits and says so in the bar. **Reset PC settings** puts the
out-of-the-box values in the form for you to review and save. After saving the bar says *waiting for the engine* and
then *active* (within a few seconds). Unsaved changes stay in the form - also when you open another page - the Settings
button shows *Unsaved*, and hiding the tray icon asks first. Fields most people never change sit in a collapsed
**Advanced** part of their section (it shows how many of them are not at their default and remembers if you left it open):
* **Password-guessing guard**: *Blocking* (on: firewall blocks; off: only reported). Advanced: *Wrong passwords allowed* (5,
  from 2 to 1000) *within* 30 minutes; *Longest block* for internet (90 days) and home-network (7 days) addresses, chosen
  from 1 hour, 1 day, 7 days, 30 days, 90 days or 1 year; *Remote Desktop over IPv6* (open). The block lengths and
  the IPv6 switch are only available while blocking is on. A value in the settings file that the form cannot show
  exactly (e.g. a window of 90 seconds) is shown as such and kept until you change it.
* **Microsoft Defender** - *Ransomware & attack rules*: *Watch & report* (default: Defender's attack surface reduction
  rules and Controlled folder access report what they would have blocked; a rule that already blocked stays blocking)
  or *Leave Defender alone* (Defender's settings go back to how they were before FreeEDR; FreeEDR only reads its own
  detections). Applies right away when saved.
* **Clipboard & network checks**: *Clipboard check* (on) and *Network threat lists* (on). Advanced: *Update the lists*
  (daily: fresh lists once a day when the internet can be reached; never: keep the copy that came with Setup, for PCs
  that must not go online - FreeEDR works offline with that copy) and *Look up who owns a VPN gateway* (on: asks the
  internet registries through rdap.org; only that address is sent).
* **Scans**: *Scan at* (06:00 and 18:00; remove a time with ×, add one with the clock and **Add**). Advanced: *Check
  logs from the last* (2 days); *Malware list address* (the address of the hash list; **Test** downloads it and counts
  the hashes). An address with a private key or password is shown as dots (the eye button shows it) and is hidden in
  the logs.

**Backup & import**: *Back up settings* saves the PC settings, your quiet-mode list and every trust to a file (if the
malware list address holds a private key, you choose whether it goes in); *Import settings* shows what a backup would
change and applies it - the PC settings and trusts with administrator approval (in steps of at most 20 changes; trusts
already here are skipped, trusts too broad for FreeEDR's rules are refused), your quiet-mode list without.

**Troubleshoot**: send a harmless test alert (off while the engine is not running), *Open logs* (engine log, scan log, logs folder), **Export alerts for a SIEM** (every alert as JSON lines with the program, what it did, its target and its MITRE ATT&CK technique, for Splunk, Elastic, Sentinel or Wazuh), restart the engine.
**Records & forensics**: export the audit log (CSV); *Forensics* starts Velociraptor (administrator approval) in a minimized window with a
new random password for its console, shown only in FreeEDR's administrator window (user name `admin`); type or copy it, click OK and the page
opens in your browser. A second click opens the page of the running one (use the same password; close Velociraptor's window and start it again
for a new one). Close its window to stop it; it also closes by itself after 2 hours, and the password stops working when it closes.
**Help**: user guide, the welcome screen again (it opens in front of the dashboard, once). Closing it with ✕ keeps the
current choices; *Got it* applies the tested trusted apps above. It does not come back at the next sign-in.

**Danger zone**: *Reset FreeEDR* (PC settings, trusts - also the Microsoft Defender trusts added from
FreeEDR, removed from Defender - flags, bans, events and every account's ignored alerts; the Microsoft Defender
choice, each account's *Just for you* choices, the install date, logs and event archive stay; for a completely fresh
start use Setup's *Clean install*). The open dashboard empties its alert list at once. A Defender trust Defender would
not remove stays listed, so you can remove it later; if the reset cannot finish, the engine is started again and the
message says so.

The dashboard reopens where and as large as you left it (on a screen that is still attached; a maximized window keeps
its normal size for later).

**Event-log archive.** FreeEDR copies the Windows logs that matter for an investigation (Sysmon, Defender, sign-ins and
account changes, new services, PowerShell scripts, scheduled tasks, Remote Desktop) into
`C:\Program Files\FreeEDR\data\archive\` as it goes, compressed, one folder per day (90 days, 1 GB at most). Someone
who clears Event Viewer cannot erase what was already copied, and the clear itself is reported at once
("Event log cleared - Was this you?"). Only administrators can read or change the archive (other accounts on the PC
cannot open it). Alerts every account can see have passwords and keys found in command lines replaced by `[hidden]`.

Every pause, resume, trust, flag and settings change is recorded (engine log, Windows Application log Event ID 3000
from source `wail2ban`, and *All ▸ Messages*).

## 7. Troubleshooting
| Symptom | Fix |
|---|---|
| Red shield, "engine is not running" / Home says "The FreeEDR engine is not responding" | *Restart engine* on that banner (or Settings ▸ Restart engine). The service also restarts itself after a failure. See `data\engine.log` |
| The dashboard crashed | Windows starts it again by itself (after it ran at least a minute); otherwise Start menu ▸ FreeEDR. Protection keeps running: the dashboard is only a viewer |
| "Sysmon driver is StopPending - restart the PC" | Restart Windows |
| "Sysmon still runs an old rule set … restart the PC" | An alert used a rule name that is not in `config\sysmonconfig.xml`: the driver still uses an older config. Restart Windows |
| Many alerts from a trusted tool | Trusted ▸ Apps, or on the alert ▸ *Trust app*. Other tools: *Trust all X starts* |
| No notifications | Settings ▸ Just for you (notification level, quiet-mode list); Windows Settings ▸ System ▸ Notifications ▸ FreeEDR; quiet-mode program running? |
| Setup says "The previous version was restored" or "Installation failed" | Read `C:\Program Files\FreeEDR\install.log` |
| You cancelled Setup before a first install | Nothing was set up; Settings > Apps > FreeEDR > Uninstall removes the leftover entry and changes no setting |
| Last scan had problems | Home ▸ Sensors & scans, or Settings ▸ Open scan log |
| A tool update failed | All ▸ Messages shows why; the previous version stays in place |
| Tray icon missing | Start menu or desktop ▸ "FreeEDR". For an account created after the install the tray waits until the engine created its folder (up to a minute) |

* **Pop-ups:** a red pop-up has the same three buttons. The same alert pops up once; repeats update it quietly
  (*(x3)*). At most 5 pop-ups a day, the rest come in one summary.
* **Code folders:** build and test noise from a folder that holds a project (git, a solution, package.json and the like)
  stays calm by itself. Credential theft, ransomware signs and malware still alert there.
## 8. Known limits
* Warn only by default: FreeEDR stops nothing until you switch a part to Enforce (see "Monitor or Enforce" below).
  Microsoft Defender's antivirus still does removal. Wail2Ban bans block network sign-ins only.
* With Remote Desktop NLA off, RDP is reachable before sign-in: Wail2Ban reports and blocks guessing, but cannot stop
  pre-authentication exploits. Keep NLA on, or limit Remote Desktop to your LAN or a VPN.
* The network check sees TCP connections that are open at its 15-second checks and the names in Windows' DNS cache; it
  cannot say which program looked up a name, and it does not see UDP traffic. The lists are public lists, not a
  complete database of bad sites. Without internet the lists stay as they came with Setup.
* The clipboard check reads text only (not copied files or pictures) and only for the signed-in account whose dashboard
  runs.
* The IOC list is a curated, high-confidence list, not a full malware database. Defender's cloud protection covers the rest.
* The vulnerability scan covers Python packages; apps are covered through winget and Windows Update.
* Unsigned unless the build is code-signed: SmartScreen may show "unknown publisher".
* x64 Windows only. Updates need github.com and the malware hash feed; a first install without Sysmon needs
  download.sysinternals.com (Windows proxy settings are used).
* Every account on the PC can read all alerts, including other users' command lines.

## 9. Recommendations after installing
* Check Trusted ▸ *Your trusts*: Controlled folder access trusts for Windows programs (`explorer.exe`,
  `dllhost.exe`) or for programs in folders your account can write to weaken ransomware protection.
* Prefer *Trust X for this rule* over all-rules trusts for Windows components.
* Remote Desktop: keep NLA on, or limit it to your LAN / a VPN.

## 10. Monitor or Enforce
Running programs, Malware and Network & sign-ins each have one On / Off switch at the top of their page: *Stop what it
catches*, *Lock away malware* and *Block bad servers*. *Turn on* (Windows asks for administrator approval) makes that
part act on what it catches:
* a program it catches is ended and its file is locked away (you can put it back);
* a connection to an address on a threat list is blocked for every program.

Only alerts marked *Act now* or *Check* are acted on, never *FYI* or *Was this you?*. Core Windows parts and FreeEDR itself
are never stopped; a misused Windows tool such as PowerShell only has that one window ended. If Enforce would stop more
than five things in a minute, it switches itself back to monitor only and tells you. A stopped alert shows
*Stopped by Enforce*; **Restore and trust** puts the file back (or unblocks the address) and stops that alert coming back.
Uninstalling keeps locked-away files in `data\enforce-quarantine\`.

**Microsoft Defender > Deep audit** (Advanced settings) adds two Defender checks that only report but can make programs
start a second later and saving into Documents slower. It is off by default.

If Microsoft Defender removes FreeEDR's engine by mistake, Home says so and offers *Open Windows Security* (to restore it
from Protection history) and *Get FreeEDR Setup* (running Setup again repairs the engine and tells Defender to leave it
alone).
