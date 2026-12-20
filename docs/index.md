# FreeEDR: start here

Every person and AI agent starts on this page. It names the one doc for each job.

| You want to | Read |
|---|---|
| Know the rules for AI agents | `AGENTS.md` |
| Start a task (what to read first) | `docs\README.md`; its table in section 4 names the docs for your task. |
| Hard rules and the full doc map | `docs/README.md` |
| See what changed | `docs/CHANGELOG.md` |
| Build, try, test, release | `dev.cmd` (try it), `dev_build.cmd` (local build), `build.cmd` (release: ask the user first), `developer_tools\Run_Tests.cmd` |
| Find private data (never in this folder) | `..\Projects_Sensitive_Data\FreeEDR\` (its `README.md` lists every file) |

## Other docs

- `docs/agents/AGENT_WORKFLOW.md`: Agent workflow: the mandatory build → test → report loop
- `docs/architecture/ARCHITECTURE.md`: Architecture: processes, trust boundaries, folders
- `docs/architecture/DATA_FILES.md`: Data files: every file in C:\Program Files\FreeEDR, settings, and the engine ↔ tray contract
- `docs/engine/COMMANDS_AND_IPC.md`: Commands, IPC, pause/audit and verdicts
- `docs/engine/DETECTION.md`: Detection: blades, the real-time pipeline, scans, allows and trusted apps
- `docs/engine/WAIL2BAN.md`: Wail2Ban: password guessing, bans, internet logins
- `docs/history/DECISIONS.md`: History, review findings and the owner's decisions
- `docs/history/STATUS.md`: Current status and open items
- `docs/history/TRAY_REWRITE_PLAN.md`: C# migration - history (completed 2026-11-06)
- `docs/install/INSTALLATION.md`: Installation: target end state, prerequisites, what the installer does, verification
- `docs/install/UNINSTALL.md`: Uninstall: what is removed and restored
- `docs/reference/POWERSHELL_PITFALLS.md`: NativeAOT, Avalonia, PowerShell 5.1, encoding and Windows pitfalls (bugs that already happened: do not reintroduce)
- `docs/tray/TRAY_GUI.md`: Dashboard implementation (`src\Edr.Tray`, FreeEDR-Tray.exe)
- `docs/user/USER_GUIDE.md`: FreeEDR user guide
