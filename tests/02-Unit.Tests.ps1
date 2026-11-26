param([string]$Repo, [switch]$Live, [switch]$Attack, [switch]$Elevated, [string]$Work)

$unitClasses = @('PatternRulesTests', 'IpTests', 'ConfigTests', 'JsonFileTests', 'ActionTests', 'SummaryTests',
                 'ProfileTests', 'GoldenModelTests', 'EngineInternalsTests', 'SignerTests', 'SingleInstanceTests', 'ReleaseTests')
Add-CSharpResults $Repo $Work $unitClasses
Add-RemainingCSharpResults $Repo $Work ($unitClasses + @('SysmonRuleTests', 'EngineDecisionTests'))
