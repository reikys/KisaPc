#requires -Version 5.1
# Only read source text and inspect syntax trees. Never load the target scripts.
[CmdletBinding()]
param([string]$Root = (Split-Path -Parent $PSScriptRoot))

$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path -LiteralPath $Root).ProviderPath
$utf8 = [Text.UTF8Encoding]::new($false, $true)
$spec = 'docs/점검기준_명세.md'
$history = 'docs/변경이력.md'
$required = @(
    'KisaPc.ps1', 'KisaPc.config.psd1', '실행.cmd', 'README.md',
    'docs/사용설명서.md', $spec, $history,
    'lib/Kisa.Core.ps1', 'lib/Kisa.Engine.ps1', 'lib/Kisa.Report.ps1',
    'lib/Kisa.CaptureWorker.ps1', 'lib/Kisa.Evidence.ps1', 'lib/Kisa.Evidence.Targets.ps1',
    'lib/Kisa.Items.ps1', 'lib/Kisa.Items.Service.ps1', 'lib/Kisa.Items.Security.ps1'
)

$text = @{}
$trees = @{}
foreach ($name in $required) {
    $path = Join-Path $Root $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing file: $name" }
    $bytes = [IO.File]::ReadAllBytes($path)
    try { $source = $utf8.GetString($bytes) } catch { throw "Invalid UTF-8: $name" }
    $text[$name] = $source.TrimStart([char]0xFEFF)
    if ([string]::IsNullOrWhiteSpace($text[$name])) { throw "Empty file: $name" }
    if ($name -notmatch '\.ps(d)?1$') { continue }
    if ($source[0] -ne [char]0xFEFF) { throw "UTF-8 BOM required for PowerShell 5.1: $name" }
    $tokens = $errors = $null
    $trees[$name] = [System.Management.Automation.Language.Parser]::ParseInput(
        $text[$name], [ref]$tokens, [ref]$errors
    )
    foreach ($issue in $errors) {
        throw "${name}:$($issue.Extent.StartLineNumber): $($issue.Message)"
    }
}

# The runtime variable and the first numbered changelog entry identify a release.
$versionPattern = '(?m)^\s*\$script:KisaVersion\s*=\s*''(\d+\.\d+\.\d+)''\s*$'
$versions = [regex]::Matches($text['lib/Kisa.Core.ps1'], $versionPattern)
if ($versions.Count -ne 1) { throw 'Expected one literal KisaVersion assignment.' }
$version = $versions[0].Groups[1].Value
$latest = [regex]::Match($text[$history], '(?m)^## +v(\d+\.\d+\.\d+)\b')
if ($latest.Groups[1].Value -ne $version) { throw "Changelog does not match v$version." }

$functions = @(foreach ($tree in $trees.Values) {
    foreach ($statement in $tree.EndBlock.Statements) {
        if ($statement -is [System.Management.Automation.Language.FunctionDefinitionAst]) { $statement }
    }
})
$catalog = @($functions | Where-Object { $_.Name -eq 'Get-KisaCatalog' })
if ($catalog.Count -ne 1) { throw 'Expected one Get-KisaCatalog function.' }
# Each row is a literal array inside the catalog function, wrapped by a unary comma.
$rows = @($catalog[0].Body.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.ArrayLiteralAst] -and
        $node.Elements[0] -is [System.Management.Automation.Language.StringConstantExpressionAst]
}, $true))

$expected = @(1..18 | ForEach-Object { 'PC-{0:D2}' -f $_ })
$headings = [regex]::Matches($text[$spec], '(?m)^### +(PC-\d+)\b[^\r\n]*')
$documented = @($headings | ForEach-Object { $_.Groups[1].Value })
if (($documented -join ',') -cne ($expected -join ',')) { throw "Check PC-01..18 headings in $spec." }
if ($rows.Count -ne $expected.Count) { throw "Expected 18 catalog rows, got $($rows.Count)." }

$handlers = @()
for ($i = 0; $i -lt $expected.Count; $i++) {
    $id = $expected[$i]
    $fields = $rows[$i].Elements
    if ($fields.Count -ne 9 -or $fields[0].Value -cne $id) { throw "Invalid catalog row for $id." }
    $number = $id.Substring(3)
    $handlers += "Test-KisaPC$number"
    $line = $headings[$i].Value
    $mode = if ($line.Contains('점검 전용')) { 'Manual' } else { 'Auto' }
    if ($fields[8].Value -cne $mode) { throw "$id should be $mode according to $spec." }
    if ($mode -eq 'Auto') { $handlers += "Repair-KisaPC$number" }
}
$actual = @($functions | ForEach-Object { $_.Name } | Where-Object { $_ -match '^(Test|Repair)-KisaPC\d+$' })
$differences = @(Compare-Object -ReferenceObject $handlers -DifferenceObject $actual)
if ($differences.Count) { throw "Missing, extra or duplicate handlers: $($differences.InputObject -join ', ')" }

Write-Output "OK KisaPc v$version | $($trees.Count) PowerShell files | $($rows.Count) catalog entries | $($handlers.Count) handlers | static checks only"
