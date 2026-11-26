
$global:FreeEdrTestResults = New-Object Collections.ArrayList
$global:FreeEdrTestSuite = ''

function Test([string]$Name, [scriptblock]$Body) {
    $r = [pscustomobject]@{ Suite = $global:FreeEdrTestSuite; Name = $Name; Result = 'PASS'; Detail = '' }
    try { $null = & $Body }
    catch {
        $m = [string]$_.Exception.Message
        if ($m.StartsWith('[SKIP] ')) { $r.Result = 'SKIP'; $r.Detail = $m.Substring(7) }
        elseif ($m.StartsWith('[WARN] ')) { $r.Result = 'WARN'; $r.Detail = $m.Substring(7) }
        else { $r.Result = 'FAIL'; $r.Detail = "$m$(if ($_.InvocationInfo.ScriptName -and $_.InvocationInfo.ScriptLineNumber) { " ($(Split-Path -Leaf $_.InvocationInfo.ScriptName):$($_.InvocationInfo.ScriptLineNumber))" })" }
    }
    [void]$global:FreeEdrTestResults.Add($r)
    $color = @{ PASS = 'Green'; FAIL = 'Red'; WARN = 'Yellow'; SKIP = 'DarkGray' }[$r.Result]
    Write-Host ("  {0,-4} {1}" -f $r.Result, $Name) -ForegroundColor $color
    if ($r.Detail -and $r.Result -ne 'PASS') { Write-Host "       $($r.Detail)" -ForegroundColor $color }
}

function Skip([string]$Why) { throw "[SKIP] $Why" }
function Known([string]$Why) { throw "[WARN] $Why" }
function Assert-True($Value, [string]$Message = 'expected true') { if (-not $Value) { throw $Message } }
function Assert-False($Value, [string]$Message = 'expected false') { if ($Value) { throw $Message } }
function Assert-Equal($Expected, $Actual, [string]$Message = '') {
    if ("$Expected" -cne "$Actual") { throw "expected '$Expected', got '$Actual'$(if ($Message) { " - $Message" })" }
}
function Assert-Match([string]$Text, [string]$Pattern, [string]$Message = '') {
    if ($Text -notmatch $Pattern) { throw "'$Pattern' not found$(if ($Message) { " - $Message" })" }
}
function Assert-NoMatch([string]$Text, [string]$Pattern, [string]$Message = '') {
    if ($Text -match $Pattern) { throw "'$Pattern' found: '$($matches[0])'$(if ($Message) { " - $Message" })" }
}

function Get-ScriptParts([string]$Path, [string[]]$Functions = @(), [string[]]$Variables = @()) {
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
    $parts = @()
    foreach ($v in $Variables) {
        $a = $ast.FindAll({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Parent -eq $ast.EndBlock -and
                                       $n.Left.Extent.Text -match ('^\$(script:)?' + [regex]::Escape($v) + '$') }, $true) | Select-Object -First 1
        if (-not $a) { throw "$Path : no script-level assignment of `$$v" }
        $parts += $a.Extent.Text
    }
    foreach ($f in $Functions) {
        $d = $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $f }, $true) | Select-Object -First 1
        if (-not $d) { throw "$Path : function $f not found" }
        $parts += $d.Extent.Text
    }
    return ($parts -join "`n")
}

function Read-Text([string]$Path) {
    $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    try { $r = New-Object IO.StreamReader($fs, (New-Object Text.UTF8Encoding($false)), $true); return $r.ReadToEnd() }
    finally { $fs.Dispose() }
}

$global:FreeEdrCSharp = $null
function Invoke-CSharpTests([string]$Repo, [string]$Work) {
    if ($null -ne $global:FreeEdrCSharp) { return $global:FreeEdrCSharp }
    $global:FreeEdrCSharp = @()
    $src = Join-Path $Repo 'src'
    $env:TEMP = Join-Path $Repo 'obj\tmp'; $env:TMP = $env:TEMP; $env:NUGET_PACKAGES = Join-Path $Repo 'obj\nuget\packages'
    $env:DOTNET_CLI_HOME = Join-Path $Repo 'obj\dotnet-home'; $env:DOTNET_NOLOGO = '1'; $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
    New-Item -ItemType Directory -Path $env:TEMP -Force | Out-Null
    $out = & dotnet build (Join-Path $src 'Edr.Core.Tests') -c Release --nologo -v q -tl:off 2>&1
    if ($LASTEXITCODE -ne 0) { throw "C# tests do not build: $(($out | Select-Object -Last 5) -join ' ')" }
    $exe = Join-Path $src 'Edr.Core.Tests\bin\Release\net10.0-windows\Edr.Core.Tests.exe'
    $xmlFile = Join-Path $Work 'csharp-tests.xml'
    Remove-Item -LiteralPath $xmlFile -Force -ErrorAction SilentlyContinue
    Push-Location (Split-Path $exe)
    try { $null = & $exe -noColor -noLogo -result-xml $xmlFile 2>&1 } finally { Pop-Location }
    if (-not (Test-Path $xmlFile)) { throw 'C# tests produced no result file' }
    [xml]$x = [IO.File]::ReadAllText($xmlFile)
    $global:FreeEdrCSharp = @(foreach ($t in $x.SelectNodes('//test')) {
        [pscustomobject]@{
            Class = ([string]$t.type).Split('.')[-1]; Name = [string]$t.name; Result = [string]$t.result
            Message = if ($t.SelectSingleNode('failure/message')) { [string]$t.SelectSingleNode('failure/message').InnerText } elseif ($t.SelectSingleNode('reason')) { [string]$t.SelectSingleNode('reason').InnerText } else { '' }
        }
    })
    Write-CSharpLogs $Repo $global:FreeEdrCSharp
    return $global:FreeEdrCSharp
}

function Get-LogsDir([string]$Repo) {
    $d = Join-Path $Repo 'logs'
    New-Item -ItemType Directory -Path $d -Force | Out-Null
    return $d
}

function Write-TestLog([string]$Repo, [string]$TestFile, [string[]]$Lines) {
    $logs = Get-LogsDir $Repo
    $artifacts = Join-Path $logs $TestFile
    if (Test-Path -LiteralPath $artifacts) { Remove-Item -LiteralPath $artifacts -Recurse -Force }
    [IO.File]::WriteAllText((Join-Path $logs "$TestFile.log"), (($Lines) -join "`r`n") + "`r`n", (New-Object Text.UTF8Encoding($false)))
}

function Write-CSharpLogs([string]$Repo, $Results) {
    $fileOf = @{}
    foreach ($cs in Get-ChildItem (Join-Path $Repo 'src\Edr.Core.Tests') -Filter '*.cs' -File) {
        foreach ($m in [regex]::Matches([IO.File]::ReadAllText($cs.FullName), '\bclass\s+(\w+)')) { $fileOf[$m.Groups[1].Value] = $cs.BaseName }
    }
    foreach ($g in @($Results) | Group-Object { if ($fileOf.ContainsKey($_.Class)) { $fileOf[$_.Class] } else { $_.Class } }) {
        $n = @{}; foreach ($k in 'Pass', 'Fail', 'Skip') { $n[$k] = @($g.Group | Where-Object { $_.Result -eq $k }).Count }
        $lines = @("$($g.Name)  $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))  pass=$($n.Pass) fail=$($n.Fail) skip=$($n.Skip)", '')
        foreach ($t in $g.Group | Sort-Object Name) {
            $lines += "$($t.Result.ToUpperInvariant()) $($t.Name -replace '^Edr\.Core\.Tests\.', '')"
            if ($t.Message) { $lines += ($t.Message -split "`n" | Select-Object -First 5 | ForEach-Object { "     $($_.TrimEnd())" }) }
        }
        Write-TestLog $Repo $g.Name $lines
    }
}

function Add-CSharpResults([string]$Repo, [string]$Work, [string[]]$Classes) {
    $all = @(Invoke-CSharpTests $Repo $Work)
    $mine = @($all | Where-Object { $Classes -contains $_.Class })
    if (-not $mine.Count) { Test "C# tests of $($Classes -join ', ')" { throw 'no C# test of these classes ran' }; return }
    foreach ($t in $mine) {
        $global:FreeEdrCurrentCSharp = $t
        Test "[C#] $($t.Name -replace '^Edr\.Core\.Tests\.', '')" {
            $r = $global:FreeEdrCurrentCSharp
            if ($r.Result -eq 'Skip') { Skip $r.Message }
            if ($r.Result -ne 'Pass') { throw (($r.Message -split "`n" | Select-Object -First 3) -join ' ') }
        }
    }
}

function Add-RemainingCSharpResults([string]$Repo, [string]$Work, [string[]]$Except) {
    $all = @(Invoke-CSharpTests $Repo $Work)
    $rest = @($all | Where-Object { $Except -notcontains $_.Class } | ForEach-Object { $_.Class } | Sort-Object -Unique)
    if (-not $rest.Count) { return }
    Add-CSharpResults $Repo $Work $rest
}
