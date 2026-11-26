# Instructions for AI agents working on FreeEDR

**Start every session with [`project_structure.txt`](project_structure.txt).** It maps the repository and routes you to
only the docs your task needs. The full workflow is in [docs/agents/AGENT_WORKFLOW.md](docs/agents/AGENT_WORKFLOW.md).

Mandatory after **every** code change:
1. Run `dev_build.cmd` (through `cmd.exe`, full path). Every gate must pass.
2. Run, **unelevated**: `powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-Tests.ps1`
3. Look into every FAIL and WARN in `tests\results\last-run.txt`. Report the `TEST RESULT` line and every SKIP.
4. Add your entry to [`docs/CHANGELOG.md`](docs/CHANGELOG.md) under `## Unreleased`: a plain-English line under
   "What's new for you" (what users notice and why it matters, no jargon) and a line under "Technical". Every agent that
   changes code does this; the build fails when code changed since the last release and "Unreleased" is empty.

**No real-PC data in git, ever.** Never copy anything from the owner's PC into a tracked file: no logs, event or
scan dumps, test fixtures, app lists, versions, settings, network details, IPs, host names / FQDNs, account / PC
names, or notes in docs or the changelog about what was seen on that machine. Tests use made-up data only; IPs come
from 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24. Write findings generically, with no machine details.
Enforced by `developer_tools\Privacy-Scan.ps1` in the build (gate `[Privacy]`) and the git hooks in `.githooks`
(pre-commit, pre-push). Never bypass them (`--no-verify`); fix the finding instead.

Never run `compiled\FreeEDR-Setup.exe` or `FreeEDR-Installer.exe` (install / uninstall) on the owner's PC without explicit approval.
