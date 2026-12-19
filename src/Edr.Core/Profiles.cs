using System.Text.Json.Nodes;

namespace Edr.Core;

public sealed record ProfileEntry(string List, string Rule = "", string Image = "", string Parent = "", string ParentSigner = "",
                                  int Ancestors = 0, string Signer = "", string Detail = "", string Match = "", string Title = "");

public sealed record AllowProfile(string Id, string Name, bool Default, string Category, string What, string[] Detect, ProfileEntry[] Entries);

public static class Profiles
{
    private static readonly string[] PsLauncherRules = ["Encoded PowerShell command", "PowerShell download or in-memory execution"];
    private static readonly string[] PsLauncherSigma =
    [
        "PowerShell Base64 Encoded FromBase64String Cmdlet", "Script Interpreter Execution From Suspicious Folder", "Potential PowerShell Command Line Obfuscation",
        "Suspicious Encoded PowerShell Command Line", "Suspicious PowerShell Encoded Command Patterns", "PowerShell Base64 Encoded Invoke Keyword", "PowerShell Base64 Encoded WMI Classes",
    ];

    public const string ClaudeParserSha256 = "73BDE9366D6C6B23AD3CF2B39B2CB26B8307CFFA38410D27A32D2A33BDEE1746";

    public const string ClaudeParserScriptSha256 = "9A6D426C6E26160CE48E266108EC77831BBA6AF60F93C9D8848CC2CB6EA2E734";

    private static IEnumerable<ProfileEntry> AiEntries(string parent, string signer) =>
        PsLauncherRules.Select(r => new ProfileEntry("realtime", Rule: r, Parent: parent, ParentSigner: signer, Ancestors: Catalog.MaxAncestors))
            .Concat(PsLauncherSigma.Select(t => new ProfileEntry("sigma", Title: t, Parent: parent, ParentSigner: signer)));

    private static List<AllowProfile>? _all;

    public static IReadOnlyList<AllowProfile> All => _all ??= Build();

    public static AllowProfile? Get(string id) => All.FirstOrDefault(p => p.Id == id);

    private static List<AllowProfile> Build()
    {
        var pr = EdrPaths.ProfilesRoot;
        var pf = EdrPaths.ProgramFiles;
        var pf86 = EdrPaths.ProgramFilesX86;
        var sysRoot = EdrPaths.SystemRoot;
        const string claudeLauncher = "$__claudeCodeScript = $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT; $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT = $null; Invoke-Expression -Command $__claudeCodeScript";
        const string claudeLauncherV2 = "$__claudeCodeScript = $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT; $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT = $null; try { if ($PSVersionTable.PSVersion.Major -ge 7) { $ErrorView = 0 } } cat" + "ch {}; Invoke-Expression -Command $__claudeCodeScript";
        return
        [
            new("claude-code", "Claude Code (Anthropic)", true, "app",
                "Claude Code's PowerShell tool: encoded syntax checks and its shell launcher. Only these PowerShell rules, only under claude.exe signed by Anthropic, PBC (or its exact launcher command line).",
                [$@"{pr}\*\AppData\Local\Claude-Data\*\claude-code", $@"{pf}\WindowsApps\AnthropicPBC.Claude_*", $@"{pr}\*\.local\bin\claude.exe", $@"{pr}\*\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\bin\claude.exe"],
                [.. AiEntries(@"*\claude.exe", Catalog.ClaudeSigner),
                 new("realtime", Rule: "PowerShell download or in-memory execution", Image: @"*\pwsh.exe", Match: "exact", Detail: $"\"C:\\Program Files\\PowerShell\\7\\pwsh.exe\"  -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{claudeLauncher}\""),
                 new("realtime", Rule: "PowerShell download or in-memory execution", Image: @"*\pwsh.exe", Match: "exact", Detail: $"pwsh.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{claudeLauncher}\""),
                 new("realtime", Rule: "PowerShell download or in-memory execution", Image: @"*\pwsh.exe", Match: "exact", Detail: "\"C:\\Program Files\\PowerShell\\7\\pwsh.exe\" -NoLogo -Command \"$__claudeCodeScript = $env:CLAUDE_CODE_SHELL_LAUNCHER_SCRIPT; Invoke-Expression ...\""),
                 new("realtime", Rule: "PowerShell download or in-memory execution", Image: StorePwsh(pf), Detail: $"\"{StorePwsh(pf)}\"  -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{claudeLauncher}\""),
                 new("realtime", Rule: "PowerShell download or in-memory execution", Image: StorePwsh(pf), Detail: $"\"{StorePwsh(pf)}\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{claudeLauncher}\""),
                 new("realtime", Rule: "PowerShell download or in-memory execution", Image: @"*\pwsh.exe", Match: "exact", Detail: $"\"C:\\Program Files\\PowerShell\\7\\pwsh.exe\"  -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{claudeLauncherV2}\""),
                 new("realtime", Rule: "PowerShell download or in-memory execution", Image: StorePwsh(pf), Detail: $"\"{StorePwsh(pf)}\"  -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{claudeLauncherV2}\""),
                 new("realtime", Rule: "Encoded PowerShell command", Image: @"*\pwsh.exe", Match: "exact", Detail: "pwsh.exe -NoProfile -EncodedCommand CgBmAHUAbgBjAHQAaQBvAG4AIABXAHIAaQB0AGUALQBSAGUAcwB1AGwAdAAoACQASgBzAG8AbgA="),
                 new("realtime", Rule: "Encoded PowerShell command", Image: @"*\pwsh.exe", Match: "sha256", Detail: ClaudeParserSha256),
                 new("sigma", Title: "PowerShell Base64 Encoded FromBase64String Cmdlet", Image: @"*\pwsh.exe", Match: "sha256", Detail: ClaudeParserSha256),
                 new("realtime", Rule: "Encoded PowerShell command", Image: @"*\pwsh.exe", Match: "encoded-sha256", Detail: ClaudeParserScriptSha256),
                 new("sigma", Title: "PowerShell Base64 Encoded FromBase64String Cmdlet", Image: @"*\pwsh.exe", Match: "encoded-sha256", Detail: ClaudeParserScriptSha256)]),
            new("openai-codex", "ChatGPT / Codex (OpenAI)", true, "app",
                "PowerShell started by the ChatGPT desktop app and the Codex agent (signed by OpenAI OpCo, LLC): commands, notification sounds, git helpers.",
                [$@"{pf}\WindowsApps\OpenAI.Codex_*", $@"{pf}\WindowsApps\OpenAI.CodexPrimaryRuntime*", $@"{pr}\*\AppData\Local\OpenAI\Codex"],
                [.. AiEntries(@"*\ChatGPT.exe", "OpenAI OpCo, LLC"), .. AiEntries(@"*\codex.exe", "OpenAI OpCo, LLC"),
                 new("sigma", Title: "System File Execution Location Anomaly", Image: CodexPwsh(pf))]),
            new("antigravity", "Antigravity (Google Gemini AI IDE)", false, "dev",
                "PowerShell started by the Antigravity (Gemini) agent, including its calls to its own local service. Off by default: Antigravity is not digitally signed and lives in a user-writable folder; enable only if trusted.",
                [$@"{pr}\*\AppData\Local\Programs\antigravity\Antigravity.exe"],
                [.. AiEntries($@"{pr}\*\AppData\Local\Programs\antigravity\*", ""),
                 new("sigma", Title: "Potential Data Exfiltration Activity Via CommandLine Tools", Parent: $@"{pr}\*\AppData\Local\Programs\antigravity\resources\bin\language_server.exe", Detail: "*http://127.0.0.1:*")]),
            new("dotnet-sdk", "Microsoft developer tools (.NET SDK, MSBuild)", true, "dev",
                "Microsoft's .NET SDK and Visual Studio MSBuild going online (NuGet packages, build servers), and the one-time start-up entry of the .NET SDK and PowerShell installers. Only copies signed by Microsoft in Program Files.",
                [$@"{pf}\dotnet\sdk", $@"{pf}\Microsoft Visual Studio"],
                [new("realtime", Rule: "Windows script/LOLBin made a network connection", Image: $@"{pf}\dotnet\sdk\*\MSBuild.exe", Signer: "Microsoft Corporation"),
                 new("realtime", Rule: "Windows script/LOLBin made a network connection", Image: $@"{pf}\Microsoft Visual Studio\*\MSBuild\Current\Bin\MSBuild.exe", Signer: "Microsoft Corporation"),
                 new("realtime", Rule: "Windows script/LOLBin made a network connection", Image: $@"{pf}\Microsoft Visual Studio\*\MSBuild\Current\Bin\amd64\MSBuild.exe", Signer: "Microsoft Corporation"),
                 new("sigma", Title: "Silenttrinity Stager Msbuild Activity", Image: $@"{pf}\dotnet\sdk\*\MSBuild.exe"),
                 new("sigma", Title: "Silenttrinity Stager Msbuild Activity", Image: $@"{pf}\Microsoft Visual Studio\*\MSBuild\Current\Bin\MSBuild.exe"),
                 new("sigma", Title: "Silenttrinity Stager Msbuild Activity", Image: $@"{pf}\Microsoft Visual Studio\*\MSBuild\Current\Bin\amd64\MSBuild.exe"),
                 new("realtime", Rule: "Startup entry added or changed (Run key)", Image: @"*\dotnet-sdk-*-win-x64.exe", Signer: "Microsoft Corporation", Detail: @"*\CurrentVersion\RunOnce\*"),
                 new("realtime", Rule: "Startup entry added or changed (Run key)", Image: @"*\PowerShell-*-win-x64.exe", Signer: "Microsoft Corporation", Detail: @"*\CurrentVersion\RunOnce\*")]),
            new("powershell-store", "PowerShell 7 from the Microsoft Store", true, "system",
                "PowerShell 7 installed from the Microsoft Store runs from Windows' protected app folder (C:\\Program Files\\WindowsApps), which one Sigma rule takes for a system program in the wrong place.",
                [$@"{pf}\WindowsApps\Microsoft.PowerShell_*_8wekyb3d8bbwe\pwsh.exe"],
                [new("sigma", Title: "System File Execution Location Anomaly", Image: StorePwsh(pf))]),
            new("vcpkg", "Visual Studio Build Tools (vcpkg shell)", true, "dev",
                "The vcpkg environment script that Visual Studio developer shells load with \"iex (get-content ...vcpkg-init.cmd)\".",
                [$@"{pf}*\Microsoft Visual Studio\*\*\VC\vcpkg\vcpkg-init.cmd"],
                [new("realtime", Rule: "PowerShell download or in-memory execution", Image: @"*\pwsh.exe", Detail: "*vcpkg-init.cmd*"),
                 new("realtime", Rule: "PowerShell download or in-memory execution", Image: @"*\powershell.exe", Detail: "*vcpkg-init.cmd*")]),
            new("wpbbin", "OEM Motherboard Boot Binary (wpbbin.exe)", true, "system",
                "Motherboard UEFI platform binary executed at boot by smss.exe (Windows Platform Binary Table / WPBT).",
                [$@"{sysRoot}\System32\wpbbin.exe"],
                [new("sigma", Title: "UEFI Persistence Via Wpbbin - ProcessCreation", Parent: $@"{sysRoot}\System32\smss.exe"),
                 new("realtime", Rule: "*", Image: $@"{sysRoot}\System32\wpbbin.exe", Parent: $@"{sysRoot}\System32\smss.exe")]),
            new("keypulse", "KeyPulse", true, "app",
                "KeyPulse starting with Windows from its per-user install folder (it is not digitally signed, so FreeEDR otherwise reports its auto-start).",
                [$@"{pr}\*\AppData\Local\Programs\KeyPulse\KeyPulse.exe"],
                [new("realtime", Rule: "*", Image: $@"{pr}\*\AppData\Local\Programs\KeyPulse\KeyPulse.exe")]),
            new("freesnip", "FreeSnip", true, "app",
                "FreeSnip setting itself to start with Windows from its installed copy in Program Files.",
                [$@"{pf}\FreeSnip\FreeSnip.exe"],
                [new("realtime", Rule: "Startup entry added or changed (Run key)", Detail: $@"*\CurrentVersion\Run\FreeSnip = ""{pf}\FreeSnip\FreeSnip.exe""*"),
                 new("realtime", Rule: "*", Image: $@"{pf}\FreeSnip\FreeSnip.exe")]),
            new("onedrive", "Microsoft OneDrive", true, "app",
                "Everything OneDrive does: start-up entries, sync service, updates and its setup program (any version; per-user copies only when signed by Microsoft).",
                [$@"{pf}\Microsoft OneDrive", $@"{pr}\*\AppData\Local\Microsoft\OneDrive\OneDrive.exe"],
                [new("realtime", Rule: "*", Image: $@"{pf}\Microsoft OneDrive\*"),
                 new("realtime", Rule: "*", Image: $@"{pr}\*\AppData\Local\Microsoft\OneDrive\OneDrive.exe", Signer: "Microsoft Corporation"),
                 new("realtime", Rule: "*", Image: $@"{pr}\*\AppData\Local\Microsoft\OneDrive\OneDriveStandaloneUpdater.exe", Signer: "Microsoft Corporation"),
                 new("realtime", Rule: "*", Image: $@"{pr}\*\AppData\Local\Microsoft\OneDrive\*\FileCoAuth.exe", Signer: "Microsoft Corporation"),
                 new("realtime", Rule: "*", Image: $@"{pr}\*\AppData\Local\Microsoft\OneDrive\*\Microsoft.SharePoint.exe", Signer: "Microsoft Corporation"),
                 new("realtime", Rule: "*", Image: $@"{pr}\*\Downloads\OneDriveSetup*.exe", Signer: "Microsoft Corporation")]),
            new("office", "Microsoft Office updates (Click-to-Run)", true, "app",
                "Office Click-to-Run: its update service and the scheduled tasks it creates.",
                [$@"{pf}\Common Files\microsoft shared\ClickToRun"],
                [new("realtime", Rule: "*", Image: $@"{pf}\Common Files\microsoft shared\ClickToRun\*"),
                 new("realtime", Rule: "Scheduled task created from command line", Parent: $@"{pf}\Common Files\microsoft shared\ClickToRun\*", Ancestors: 1),
                 new("realtime", Rule: "Scheduled task created from command line", Image: $@"{sysRoot}\System32\schtasks.exe", Parent: $@"{pf}\Microsoft Office\root\Integration\Integrator.exe", Detail: @"*/tn ""Microsoft\Office\*")]),
            new("google-drive", "Google Drive", true, "app",
                "Google Drive for desktop (any version): its start-up entry, everything it runs from its install folder, and Google's updater setting its start-up entry.",
                [$@"{pf}\Google\Drive File Stream"],
                [new("realtime", Rule: "*", Image: $@"{pf}\Google\Drive File Stream\*"),
                 new("realtime", Rule: "Startup entry added or changed (Run key)", Image: $@"{sysRoot}\SystemTemp\GoogleUpdater_*\setup.exe", Detail: $@"*\CurrentVersion\Run\GoogleDriveFS = ""{pf}\Google\Drive File Stream\*")]),
            new("razer", "Razer (Synapse / Cortex / App Engine)", true, "app",
                "Razer software from its install folders (start-up entries, updates).",
                [$@"{pf}\Razer", $@"{pf86}\Razer"],
                [new("realtime", Rule: "*", Image: $@"{pf}\Razer\*", Signer: RazerSigner), new("realtime", Rule: "*", Image: $@"{pf86}\Razer\*", Signer: RazerSigner)]),
            new("installers", "Software installers (one-time RunOnce entries)", false, "system",
                "Installers (Visual C++, .NET, Python, ...) add a one-time \"RunOnce\" start-up entry to finish setup. Off by default: malware can use RunOnce too.",
                [],
                [new("realtime", Rule: "Startup entry added or changed (Run key)", Detail: @"*\CurrentVersion\RunOnce\*")]),
            new("edge", "Microsoft Edge & WebView (browser updates)", true, "app",
                "Microsoft Edge and WebView updates: cleanup tasks in RunOnce (msedge_cleanup), and Edge's own \"start with Windows\" entry (MicrosoftEdgeAutoLaunch).",
                [$@"{pf86}\Microsoft\Edge\Application\msedge.exe", $@"{pf}\Microsoft\Edge\Application\msedge.exe", $@"{pf86}\Microsoft\EdgeWebView\Application\msedgewebview.exe"],
                [new("realtime", Rule: "Startup entry added or changed (Run key)", Image: @"*\Microsoft\Edge*\Application\*\Installer\setup.exe", Detail: "*msedge_cleanup*"),
                 new("realtime", Rule: "Startup entry added or changed (Run key)", Image: $@"{sysRoot}\System32\runonce.exe", Detail: "*msedge_cleanup*"),
                 new("realtime", Rule: "Startup entry added or changed (Run key)", Image: $@"{pf86}\Microsoft\Edge\Application\msedge.exe", Signer: "Microsoft Corporation", Detail: $@"*\CurrentVersion\Run\MicrosoftEdgeAutoLaunch_* = ""{pf86}\Microsoft\Edge\Application\msedge.exe""*"),
                 new("realtime", Rule: "Startup entry added or changed (Run key)", Image: $@"{pf}\Microsoft\Edge\Application\msedge.exe", Signer: "Microsoft Corporation", Detail: $@"*\CurrentVersion\Run\MicrosoftEdgeAutoLaunch_* = ""{pf}\Microsoft\Edge\Application\msedge.exe""*")]),
            new("zoom", "Zoom Workplace (meeting launcher)", true, "app",
                "Zoom temporary web joiner / launcher executed from Downloads when joining a meeting from a browser (signed by Zoom Video Communications, Inc.).",
                [$@"{pr}\*\AppData\Roaming\Zoom\bin\Zoom.exe", $@"{pf}\Zoom\bin\Zoom.exe", $@"{pf86}\Zoom\bin\Zoom.exe"],
                [new("realtime", Rule: "Executable launched from Downloads", Image: @"*Downloads\Zoom*.exe", Signer: "Zoom Video Communications, Inc.")]),
            new("teams", "Microsoft Teams", true, "app",
                "Microsoft Teams desktop client, meeting audio/video helper processes, and updates.",
                [$@"{pr}\*\AppData\Local\Microsoft\Teams\current\Teams.exe", $@"{pr}\*\AppData\Local\Microsoft\Teams\Update.exe", $@"{pf}\WindowsApps\MSTeams_*"],
                [new("realtime", Rule: "*", Image: $@"{pr}\*\AppData\Local\Microsoft\Teams\current\Teams.exe", Signer: "Microsoft Corporation"),
                 new("realtime", Rule: "*", Image: $@"{pr}\*\AppData\Local\Microsoft\Teams\Update.exe", Signer: "Microsoft Corporation"),
                 new("realtime", Rule: "*", Image: $@"{pf}\WindowsApps\MSTeams_*\ms-teams.exe", Signer: "Microsoft Corporation"),
                 new("realtime", Rule: "*", Image: $@"{pf}\WindowsApps\MSTeams_*\ms-teamsupdate.exe", Signer: "Microsoft Corporation")]),
            new("slack", "Slack", true, "app",
                "Slack desktop client, background worker processes, and updater.",
                [$@"{pf}\Slack\slack.exe", $@"{pr}\*\AppData\Local\slack\slack.exe"],
                [new("realtime", Rule: "*", Image: $@"{pf}\Slack\slack.exe"),
                 new("realtime", Rule: "*", Image: $@"{pf}\Slack\*", Signer: "Slack Technologies, LLC"),
                 new("realtime", Rule: "*", Image: $@"{pr}\*\AppData\Local\slack\*", Signer: "Slack Technologies, LLC"),
                 new("realtime", Rule: "*", Image: $@"{pr}\*\AppData\Local\slack\Update.exe", Signer: "Slack Technologies, LLC")]),
            new("webex", "Cisco Webex", true, "app",
                "Cisco Webex meetings, collaboration host, and meeting launcher.",
                [$@"{pf}\Cisco Systems\Cisco Webex Meetings", $@"{pf86}\Cisco Systems\Cisco Webex Meetings", $@"{pr}\*\AppData\Local\CiscoSparkLauncher\CiscoCollabHost.exe", $@"{pr}\*\AppData\Local\WebEx\webexmta.exe"],
                [new("realtime", Rule: "*", Image: $@"{pf}\Cisco Systems\Cisco Webex Meetings\*"),
                 new("realtime", Rule: "*", Image: $@"{pf86}\Cisco Systems\Cisco Webex Meetings\*"),
                 new("realtime", Rule: "*", Image: $@"{pr}\*\AppData\Local\CiscoSparkLauncher\*", Signer: "Cisco Systems, Inc."),
                 new("realtime", Rule: "*", Image: $@"{pr}\*\AppData\Local\WebEx\*", Signer: "Cisco Systems, Inc.")]),
            new("vscode", "Visual Studio Code (Microsoft)", true, "dev",
                "Visual Studio Code, internal node/git workers, terminal shells, and updates (signed by Microsoft Corporation).",
                [$@"{pf}\Microsoft VS Code\Code.exe", $@"{pr}\*\AppData\Local\Programs\Microsoft VS Code\Code.exe"],
                [new("realtime", Rule: "*", Image: $@"{pf}\Microsoft VS Code\*", Signer: "Microsoft Corporation"),
                 new("realtime", Rule: "*", Image: $@"{pr}\*\AppData\Local\Programs\Microsoft VS Code\Code.exe", Signer: "Microsoft Corporation"),
                 new("realtime", Rule: "PowerShell download or in-memory execution", Parent: @"*\Code.exe", ParentSigner: "Microsoft Corporation", Ancestors: Catalog.MaxAncestors),
                 new("realtime", Rule: "Encoded PowerShell command", Parent: @"*\Code.exe", ParentSigner: "Microsoft Corporation", Ancestors: Catalog.MaxAncestors),
                 new("sigma", Title: "Suspicious PowerShell Invocations - Specific", Parent: @"*\Code.exe", ParentSigner: "Microsoft Corporation")]),
            new("git", "Git for Windows", true, "dev",
                "Git for Windows (git, sh, bash) and developer command-line scripts.",
                [$@"{pf}\Git\cmd\git.exe", $@"{pf86}\Git\cmd\git.exe", $@"{pr}\*\AppData\Local\Programs\Git\cmd\git.exe"],
                [new("realtime", Rule: "*", Image: $@"{pf}\Git\*", Signer: GitSigner),
                 new("realtime", Rule: "*", Image: $@"{pf86}\Git\*", Signer: GitSigner),
                 new("realtime", Rule: "*", Image: $@"{pr}\*\AppData\Local\Programs\Git\*", Signer: GitSigner),
                 new("sigma", Title: "Standard Shells Spawning Suspicious Child Processes", Parent: $@"{pf}\Git\*\git.exe"),
                 new("sigma", Title: "Standard Shells Spawning Suspicious Child Processes", Parent: $@"{pr}\*\AppData\Local\Programs\Git\*\git.exe")]),
            new("docker", "Docker Desktop", true, "dev",
                "Docker Desktop, com.docker.backend.exe, and virtualization helper scripts.",
                [$@"{pf}\Docker\Docker\Docker Desktop.exe"],
                [new("realtime", Rule: "*", Image: $@"{pf}\Docker\Docker\*", Signer: "Docker Inc"),
                 new("realtime", Rule: "PowerShell download or in-memory execution", Parent: @"*\Docker Desktop.exe", ParentSigner: "Docker Inc", Ancestors: 2),
                 new("realtime", Rule: "Encoded PowerShell command", Parent: @"*\Docker Desktop.exe", ParentSigner: "Docker Inc", Ancestors: 2)]),
            new("chrome", "Google Chrome", true, "app",
                "Google Chrome browser, recovery helpers, and background GoogleUpdate service.",
                [$@"{pf}\Google\Chrome\Application\chrome.exe", $@"{pf86}\Google\Chrome\Application\chrome.exe"],
                [new("realtime", Rule: "*", Image: $@"{pf}\Google\Chrome\Application\chrome.exe", Signer: GoogleSigner),
                 new("realtime", Rule: "*", Image: $@"{pf86}\Google\Chrome\Application\chrome.exe", Signer: GoogleSigner),
                 new("realtime", Rule: "*", Image: $@"{pf86}\Google\Update\GoogleUpdate.exe", Signer: "Google LLC"),
                 new("realtime", Rule: "*", Image: $@"{pf}\Google\Update\GoogleUpdate.exe", Signer: "Google LLC")]),
            new("dropbox", "Dropbox", true, "app",
                "Dropbox sync client and background updates (signed by Dropbox, Inc.).",
                [$@"{pf86}\Dropbox\Client\Dropbox.exe", $@"{pf}\Dropbox\Client\Dropbox.exe", $@"{pr}\*\AppData\Local\Dropbox\bin\Dropbox.exe"],
                [new("realtime", Rule: "*", Image: $@"{pf86}\Dropbox\Client\*", Signer: "Dropbox, Inc."),
                 new("realtime", Rule: "*", Image: $@"{pf}\Dropbox\Client\*", Signer: "Dropbox, Inc."),
                 new("realtime", Rule: "*", Image: $@"{pr}\*\AppData\Local\Dropbox\bin\*", Signer: "Dropbox, Inc."),
                 new("realtime", Rule: "*", Image: $@"{pr}\*\AppData\Local\Dropbox\Update\DropboxUpdate.exe", Signer: "Dropbox, Inc.")]),
        ];
    }

    public const string GitSigner = "Johannes Schindelin";
    public const string GoogleSigner = "Google LLC";
    public const string RazerSigner = "Razer USA Ltd.";

    public static string StorePwsh(string programFiles) => $@"{programFiles}\WindowsApps\Microsoft.PowerShell_*_8wekyb3d8bbwe\pwsh.exe";

    public static string CodexPwsh(string programFiles) => $@"{programFiles}\WindowsApps\OpenAI.CodexPrimaryRuntime*_3k8sg7r9htsxt\dependencies\native\powershell\pwsh.exe";

    public static bool CoversSigma(string profileId, string title) =>
        Get(profileId) is { } p && p.Entries.Any(e => e.List == "sigma" && (e.Title == title || e.Title == "*"));

    public static readonly string[] RefreshedOnUpgrade = ["claude-code", "openai-codex", "powershell-store","vcpkg", "antigravity", "edge", "wpbbin", "keypulse", "freesnip", "onedrive", "teams", "vscode", "git", "docker", "chrome", "razer", "office", "google-drive", "dotnet-sdk"];

    public static readonly string[] Retired = ["freeedr-build"];

    public static readonly string[] LegacyReAdded = ["wpbbin", "edge", "zoom", "teams", "slack", "webex", "vscode", "git", "docker", "chrome", "dropbox"];

    public static IEnumerable<AllowProfile> NewDefaults(IReadOnlySet<string> offered) =>
        All.Where(p => p.Default && !offered.Contains(p.Id) && IsInstalled(p));

    public static bool IsInstalled(AllowProfile p) => p.Detect.Length == 0 || p.Detect.Any(PathGlob.Exists);

    public static AllowProfile? FindFor(Rec e, Func<string, bool> isOn, ISignerLookup signers) =>
        All.FirstOrDefault(p => !isOn(p.Id) && p.Entries.Any(en => EntryMatches(en, e, signers)));

    public static bool EntryMatches(ProfileEntry x, Rec e, ISignerLookup signers)
    {
        if (x.List == "realtime" && Ps.Eq(e.S("blade"), "realtime"))
        {
            if (x.Rule.Length > 0 && x.Rule != "*" && x.Rule != e.S("rule")) return false;
            if (x.Image.Length > 0 && !Ps.Like(e.S("process"), x.Image)) return false;
            if (x.Detail.Length > 0 && !Detection.DetailMatches(e.S("detail"), x.Detail, x.Match)) return false;
            if (x.Parent.Length > 0)
            {
                var chain = new[] { e.S("parent") }.Concat(e.Strings("ancestors")).Where(c => c.Length > 0).Take(Math.Max(1, x.Ancestors));
                if (!chain.Any(c => Ps.Like(c, x.Parent) && (x.ParentSigner.Length == 0 || Ps.Eq(signers.SignerOf(c), x.ParentSigner)))) return false;
            }
            if (x.Signer.Length > 0 && !Ps.Eq(signers.SignerOf(e.S("process")), x.Signer)) return false;
            return x.Image.Length > 0 || x.Parent.Length > 0 || x.Signer.Length > 0 || x.Detail.Length > 0;
        }
        if (x.List == "sigma" && Ps.Eq(e.S("blade"), "sigma"))
        {
            if (x.Title.Length > 0 && x.Title != "*" && x.Title != e.S("title")) return false;
            var sp = SigmaProcess.Of(e);
            if (x.Parent.Length > 0 && !(Ps.Like(sp.Parent, x.Parent) && (x.ParentSigner.Length == 0 || Ps.Eq(signers.SignerOf(sp.Parent), x.ParentSigner)))) return false;
            if (x.Image.Length > 0 && (sp.Image.Length == 0 || !Ps.Like(sp.Image, x.Image))) return false;
            if (x.Detail.Length > 0 && (sp.CmdLine.Length == 0 || !Detection.DetailMatches(sp.CmdLine, x.Detail, x.Match))) return false;
            return x.Parent.Length > 0 || x.Image.Length > 0 || x.Detail.Length > 0 || (x.Title.Length > 0 && x.Title != "*");
        }
        return false;
    }

    public static IEnumerable<JsonObject> Ops(AllowProfile p) => p.Entries.Select(e => ToOp(e, p.Id));

    public static JsonObject ToOp(ProfileEntry e, string profile)
    {
        var op = new JsonObject { ["action"] = "exclude", ["blade"] = e.List, ["profile"] = profile };
        if (e.List == "realtime")
        {
            op["rule"] = e.Rule.Length > 0 ? e.Rule : "*";
            op["image"] = e.Image;
            op["parent"] = e.Parent;
            if (e.ParentSigner.Length > 0) op["parentSigner"] = e.ParentSigner;
            if (e.Ancestors > 0) op["ancestors"] = e.Ancestors;
            if (e.Signer.Length > 0) op["signer"] = e.Signer;
            if (e.Detail.Length > 0) op["detail"] = e.Detail;
            if (e.Match.Length > 0) op["match"] = e.Match;
        }
        else
        {
            op["title"] = e.Title;
            op["parent"] = e.Parent;
            op["parentSigner"] = e.ParentSigner;
            if (e.Image.Length > 0) op["image"] = e.Image;
            if (e.Detail.Length > 0) op["detail"] = e.Detail;
            if (e.Match.Length > 0) op["match"] = e.Match;
        }
        return op;
    }
}

public static class PathGlob
{
    public static bool Exists(string pattern) => Expand(pattern).Any();

    public static IEnumerable<string> Expand(string pattern)
    {
        var segs = pattern.Split('\\');
        if (segs.Length == 0) yield break;
        IEnumerable<string> current = [segs[0].EndsWith(':') ? segs[0] + "\\" : segs[0]];
        if (segs[0].Contains('*') || segs[0].Contains('?')) yield break;
        for (var i = 1; i < segs.Length; i++)
        {
            var seg = segs[i];
            if (seg.Length == 0) continue;
            var last = i == segs.Length - 1;
            var next = new List<string>();
            foreach (var dir in current)
            {
                try
                {
                    if (!Directory.Exists(dir)) continue;
                    if (seg.Contains('*') || seg.Contains('?'))
                        next.AddRange(last ? Directory.EnumerateFileSystemEntries(dir, seg) : Directory.EnumerateDirectories(dir, seg));
                    else
                    {
                        var p = Path.Combine(dir, seg);
                        if (last ? File.Exists(p) || Directory.Exists(p) : Directory.Exists(p)) next.Add(p);
                    }
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
                if (next.Count > 2000) break;
            }
            current = next;
        }
        foreach (var c in current) yield return c;
    }
}
