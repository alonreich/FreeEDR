param([string]$Repo, [switch]$Live, [switch]$Attack, [switch]$Elevated, [string]$Work)

$unitClasses = @('PatternRulesTests', 'IpTests', 'ConfigTests', 'JsonFileTests', 'ActionTests', 'SummaryTests',
                 'ProfileTests', 'GoldenModelTests', 'EngineInternalsTests', 'SignerTests', 'SingleInstanceTests', 'ReleaseTests')
Add-CSharpResults $Repo $Work $unitClasses
Add-RemainingCSharpResults $Repo $Work ($unitClasses + @('SysmonRuleTests', 'EngineDecisionTests'))
Test 'UI: no text sticks out of its frame or is cut off (every page, Simple and Expert, two window sizes)' {
    $exe = Join-Path $Repo 'obj\EdrBuild\publish\Edr.Tray\FreeEDR-Tray.exe'
    if (-not (Test-Path $exe)) { Skip 'the tray is not built yet: run dev_build.cmd first' }
    foreach ($fx in 'synthetic-a', 'synthetic-c') {
        $root = Join-Path $Work "layout-$fx"
        if (Test-Path $root) { Remove-Item -LiteralPath $root -Recurse -Force }
        Copy-Item -Recurse -LiteralPath (Join-Path $Repo "src\Edr.Core.Tests\Fixtures\$fx\inputs") -Destination $root
        $shots = Join-Path $root 'shots'
        $p = Start-Process -FilePath $exe -ArgumentList '--dev', '--root', $root, '--local', (Join-Path $root 'local'), '--screenshot', $shots -PassThru -NoNewWindow
        if (-not $p.WaitForExit(300000)) { Stop-Process -Id $p.Id -Force; throw "${fx}: the tray did not finish within 5 minutes" }
        $file = Join-Path $shots 'layout-problems.txt'
        Assert-True (Test-Path $file) "${fx}: the tray did not write its layout check (exit $($p.ExitCode))"
        $bad = @(Get-Content $file | Where-Object { $_.Trim() })
        Assert-True (-not $bad.Count) "${fx}: $($bad.Count) text problem(s): $(($bad | Select-Object -First 10) -join ' | ')"
    }
}