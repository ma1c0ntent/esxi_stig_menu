#Requires -Version 5.1
<#
.SYNOPSIS
  Syncs checklist fields into Rules\ESXi80_Rules.ps1 from Blank_Checklists\ESXi80_V2R3_BlankChecklist.cklb:
  - Severity = 'low|medium|high' (after STIG_ID)
  - RuleTitle = '...' from rule_title (after Severity), used as the grid Title in the app.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$cklbPath  = Join-Path $root 'Blank_Checklists\ESXi80_V2R3_BlankChecklist.cklb'
$rulesPath = Join-Path $root 'Rules\ESXi80_Rules.ps1'

if (-not (Test-Path -LiteralPath $cklbPath)) { throw "Missing: $cklbPath" }
if (-not (Test-Path -LiteralPath $rulesPath)) { throw "Missing: $rulesPath" }

function Escape-ForSingleQuotedPsString {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    $flat = ($Text -replace "[\r\n]+", ' ').Trim()
    return $flat.Replace("'", "''")
}

$doc = Get-Content -LiteralPath $cklbPath -Raw -Encoding UTF8 | ConvertFrom-Json
$sevMap = @{}
$titleMap = @{}
foreach ($entry in $doc.stigs[0].rules) {
    $id = [string]$entry.group_id
    $sevMap[$id] = [string]$entry.severity
    $titleMap[$id] = [string]$entry.rule_title
}

$lines = Get-Content -LiteralPath $rulesPath -Encoding UTF8
$out = [System.Collections.ArrayList]::new()
$i = 0
while ($i -lt $lines.Count) {
    $line = $lines[$i]
    if ($line -match "^\s+VULN_ID = '([^']+)'") {
        $vid = $Matches[1]
        [void]$out.Add($line)
        $i++

        if ($i -ge $lines.Count) { throw "Unexpected EOF after VULN_ID $vid" }
        $stigLine = $lines[$i]
        if ($stigLine -notmatch "^\s+STIG_ID = ") {
            throw "Expected STIG_ID after VULN_ID $vid, found: $stigLine"
        }
        [void]$out.Add($stigLine)
        $i++

        # Severity
        $next = if ($i -lt $lines.Count) { $lines[$i] } else { '' }
        if ($next -match "^\s+Severity = ") {
            [void]$out.Add($next)
            $i++
        }
        else {
            $sv = $sevMap[$vid]
            if (-not $sv) {
                Write-Warning "No checklist severity for $vid"
                $sv = 'unknown'
            }
            [void]$out.Add("    Severity = '$(Escape-ForSingleQuotedPsString $sv)'")
        }

        # RuleTitle (from checklist rule_title)
        $next2 = if ($i -lt $lines.Count) { $lines[$i] } else { '' }
        if ($next2 -match "^\s+RuleTitle = ") {
            [void]$out.Add($next2)
            $i++
        }
        else {
            $rt = $titleMap[$vid]
            if (-not $rt) {
                Write-Warning "No checklist rule_title for $vid"
                $rt = ''
            }
            [void]$out.Add("    RuleTitle = '$(Escape-ForSingleQuotedPsString $rt)'")
        }

        continue
    }
    [void]$out.Add($line)
    $i++
}

$out | Set-Content -LiteralPath $rulesPath -Encoding UTF8
Write-Host "Updated $rulesPath ($($sevMap.Count) checklist entries; Severity + RuleTitle)."
