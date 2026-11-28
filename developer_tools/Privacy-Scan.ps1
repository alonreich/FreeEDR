<#
Privacy guard: fails when personal data of the PC it runs on (or any real-world data) would reach git.
Runs from the build (EdrBuild), the pre-commit hook (-Staged) and the pre-push hook (-Commits).

  Privacy-Scan.ps1                  every tracked and new (not ignored) file in the working tree
  Privacy-Scan.ps1 -Staged          what is staged for the next commit
  Privacy-Scan.ps1 -Commits 'a..b'  added lines, file names and messages of those commits
  Privacy-Scan.ps1 -Path f1,f2      the given files (used by the tests)
  -ShowValues                       print matched values unmasked (local use only)

Checks: this PC's account / PC / domain name, FQDN, account SID and LAN IPs; extra private terms from
%USERPROFILE%\.freeedr-private.txt (one per line, never committed: real email, name, public IP, home network or
host names); real e-mail addresses; public IPv4 addresses not in developer_tools\privacy-allow.txt; real SIDs;
"checked on the owner's PC"-style notes; live-PC dumps (Fixtures\live*, .evtx, .etl, .dmp, .pcap, .har, .log,
key files). Exit 0 = clean, 1 = findings. Matched values are masked in the output.
#>
param([switch]$Staged, [string]$Commits = '', [string[]]$Path = @(), [string]$Repo, [switch]$ShowValues)

$ErrorActionPreference = 'Stop'
if (-not $Repo) { $Repo = Split-Path -Parent $PSScriptRoot }
Set-Location -LiteralPath $Repo
$Self = @('developer_tools/Privacy-Scan.ps1', 'developer_tools/privacy-allow.txt')

function Get-Mask([string]$v) { if ($ShowValues) { return $v }; if ($v.Length -le 3) { return '***' } return $v.Substring(0, 2) + ('*' * [Math]::Min(8, $v.Length - 2)) }
function Get-Bounded([string]$term) { '(?<![A-Za-z0-9])' + [regex]::Escape($term) + '(?![A-Za-z0-9])' }

$identity = New-Object System.Collections.Generic.List[object]
function Add-Term([string]$kind, [string]$term) {
    if ($term -and $term.Trim().Length -ge 3) { $identity.Add([pscustomobject]@{ Kind = $kind; Rx = (Get-Bounded $term.Trim()) }) }
}
Add-Term 'this PC''s account name' $env:USERNAME
Add-Term 'this PC''s name' $env:COMPUTERNAME
Add-Term 'this PC''s domain' $env:USERDNSDOMAIN
try { $fqdn = [System.Net.Dns]::GetHostEntry('').HostName; if ($fqdn -ne $env:COMPUTERNAME) { Add-Term 'this PC''s host name (FQDN)' $fqdn } } catch { }
try { Add-Term 'this account''s SID' ([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value) } catch { }
try {
    foreach ($ip in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | ForEach-Object { $_.GetIPProperties().UnicastAddresses } |
             Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.Address.ToString() }) {
        if ($ip -notmatch '^(127\.|169\.254\.)' -and $ip -notmatch '\.(0|1|255)$') { Add-Term 'this PC''s IP address' $ip }
    }
} catch { }
$mail = (& git config user.email 2>$null)
if ($mail -and $mail -notmatch 'noreply' -and $mail -notmatch '(?i)@(([a-z0-9-]+\.)*example\.(com|org|net)|([a-z0-9-]+\.)+(test|invalid|example|localhost))$') { Add-Term 'your git e-mail' $mail }
$private = Join-Path $env:USERPROFILE '.freeedr-private.txt'
if (Test-Path -LiteralPath $private) {
    foreach ($l in [IO.File]::ReadAllLines($private)) { if ($l.Trim() -and -not $l.Trim().StartsWith('#')) { Add-Term 'a private term (.freeedr-private.txt)' $l } }
}

$allowIps = @{}
$allowFile = Join-Path $Repo 'developer_tools\privacy-allow.txt'
if (Test-Path -LiteralPath $allowFile) {
    foreach ($l in [IO.File]::ReadAllLines($allowFile)) { if ($l -match '^\s*ip\s+([0-9.]+)') { $allowIps[$Matches[1]] = $true } }
}

$rxEmail = [regex]'(?i)\b[A-Z0-9._%+-]+@([A-Z0-9-]+\.)+[A-Z]{2,}\b'
$rxOkEmail = [regex]'(?i)(@users\.noreply\.github\.com|^noreply@anthropic\.com|@(([a-z0-9-]+\.)*example(-[a-z0-9-]+)?\.(com|org|net)|([a-z0-9-]+\.)+(test|invalid|example|localhost)))$'
$rxIp = [regex]'(?<![\w.\\/-])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\w\\/-]|\.\d)'
$rxVersion = [regex]'(?i)(version|ver\.?|build|release|v)\s*[:=]?\s*["'']?\s*$'
$rxSid = [regex]'S-1-5-21-(\d{6,10})-(\d{6,10})-(\d{6,10})'
$rxNote = [regex]'(?i)((checked|found|seen|reproduced|measured|observed|tested|run|ran)\s+on\s+(the\s+|my\s+|your\s+)?(owner''?s|real|live|my)\s+(pc|machine|computer|install)|owner''?s\s+(pc|machine|computer|install)\s*[:(]|(review|audit|snapshot|dump|copy)\s+of\s+(the\s+)?(owner''?s|my|a real|the real|a live)\s+(pc|machine|computer|install))'
$rxBadName = [regex]'(?i)(^|/)fixtures/live[^/]*/|\.(evtx|etl|dmp|mdmp|pcap|pcapng|har|log|pem|pfx|p12|key|kdbx|env)$'

function Test-PublicIp([string]$ip) {
    $o = $ip.Split('.') | ForEach-Object { [int]$_ }
    if ($o[0] -in 0, 10, 127 -or $o[0] -ge 224) { return $false }
    if ($o[0] -eq 100 -and $o[1] -ge 64 -and $o[1] -le 127) { return $false }
    if ($o[0] -eq 169 -and $o[1] -eq 254) { return $false }
    if ($o[0] -eq 172 -and $o[1] -ge 16 -and $o[1] -le 31) { return $false }
    if ($o[0] -eq 192 -and $o[1] -eq 168) { return $false }
    if ($o[0] -eq 192 -and $o[1] -eq 0 -and $o[2] -in 0, 2) { return $false }
    if ($o[0] -eq 198 -and ($o[1] -in 18, 19 -or ($o[1] -eq 51 -and $o[2] -eq 100))) { return $false }
    if ($o[0] -eq 203 -and $o[1] -eq 0 -and $o[2] -eq 113) { return $false }
    if ($o[1] -eq 0 -and $o[2] -eq 0 -and $o[3] -eq 0) { return $false }
    return $true
}
function Test-RealSid($m) {
    foreach ($g in 1..3) { $p = $m.Groups[$g].Value; if ($p -notmatch '^(\d)\1+$' -and $p -notmatch '^[1-9]0+$') { return $true } }
    return $false
}

$findings = New-Object System.Collections.Generic.List[string]
function Add-Finding([string]$where, [string]$kind, [string]$value) { $findings.Add("$where : $kind [$(Get-Mask $value)]") }

function Test-Line([string]$where, [string]$line) {
    foreach ($t in $identity) { $m = [regex]::Match($line, $t.Rx, 'IgnoreCase'); if ($m.Success) { Add-Finding $where $t.Kind $m.Value } }
    foreach ($m in $rxEmail.Matches($line)) { if (-not $rxOkEmail.IsMatch($m.Value)) { Add-Finding $where 'real-looking e-mail address (use name@example.com)' $m.Value } }
    if ($where -notmatch 'packages\.lock\.json') { foreach ($m in $rxIp.Matches($line)) {
        $ip = $m.Groups[1].Value
        if ($rxVersion.IsMatch($line.Substring(0, $m.Index))) { continue }
        if ((Test-PublicIp $ip) -and -not $allowIps.ContainsKey($ip)) { Add-Finding $where 'public IP (use 192.0.2.x / 198.51.100.x / 203.0.113.x, or list it in developer_tools\privacy-allow.txt with a reason)' $ip }
    } }
    foreach ($m in $rxSid.Matches($line)) { if (Test-RealSid $m) { Add-Finding $where 'real-looking account SID (use S-1-5-21-1-2-3-1001)' $m.Value } }
    $m = $rxNote.Match($line); if ($m.Success) { Add-Finding $where 'note about a real PC (write findings without machine details)' $m.Value }
}
function Test-Name([string]$name) {
    $n = $name.Replace('\', '/')
    if ($Self -contains $n) { return $false }
    if ($rxBadName.IsMatch($n)) { Add-Finding $n 'live-PC data or key file must not be in git' $n }
    Test-Line "$n (file name)" $n
    return $true
}
function Test-Content([string]$name, [byte[]]$bytes) {
    if ($bytes.Length -gt 20MB -or [Array]::IndexOf($bytes, [byte]0) -ge 0) { return }
    $lines = [Text.Encoding]::UTF8.GetString($bytes) -split "`r?`n"
    for ($i = 0; $i -lt $lines.Length; $i++) { if ($lines[$i].Length -lt 20000) { Test-Line "$($name):$($i + 1)" $lines[$i] } }
}

if ($Path.Count) {
    foreach ($p in $Path) {
        $full = (Resolve-Path -LiteralPath $p).Path
        $n = if ($full.StartsWith($Repo.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { $full.Substring($Repo.TrimEnd('\').Length + 1) } else { Split-Path -Leaf $full }
        if (Test-Name $n) { Test-Content $n ([IO.File]::ReadAllBytes($full)) }
    }
}
elseif ($Commits) {
    foreach ($c in (& git rev-list @($Commits.Trim() -split '\s+'))) {
        $short = $c.Substring(0, 10)
        Test-Line "commit $short (message)" ((& git log -1 --format='%an %ae %cn %ce%n%B' $c) -join "`n")
        $file = ''
        foreach ($l in (& git show --format= --no-renames -U0 --no-color $c)) {
            if ($l -like '+++ b/*') { $file = $l.Substring(6); if (-not (Test-Name $file)) { $file = '' } ; continue }
            if ($file -and $l.StartsWith('+') -and -not $l.StartsWith('+++')) { Test-Line "commit $short $file" $l.Substring(1) }
        }
    }
}
elseif ($Staged) {
    foreach ($n in (& git diff --cached --name-only --diff-filter=ACMR)) {
        if (Test-Name $n) {
            $tmp = [IO.Path]::GetTempFileName()
            try { & cmd /c "git show "":$n"" > ""$tmp""" ; Test-Content $n ([IO.File]::ReadAllBytes($tmp)) } finally { Remove-Item -LiteralPath $tmp -Force }
        }
    }
}
else {
    foreach ($n in (& git ls-files -co --exclude-standard)) {
        if ((Test-Path -LiteralPath $n -PathType Leaf) -and (Test-Name $n)) { Test-Content $n ([IO.File]::ReadAllBytes((Join-Path $Repo $n))) }
    }
}

if ($findings.Count) {
    Write-Host "PRIVACY: $($findings.Count) finding(s): personal or real-world data must not reach git (AGENTS.md):" -ForegroundColor Red
    $findings | Select-Object -First 200 | ForEach-Object { Write-Host "  $_" }
    exit 1
}
Write-Host "[Privacy] no personal data found ($($identity.Count) PC-specific terms checked)"
exit 0
