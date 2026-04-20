#Requires -Version 5.1
<#
.SYNOPSIS
  Runs STIG rules for one connected ESXi host and writes a completed .cklb checklist.

.DESCRIPTION
  Expects an active PowerCLI session (Connect-VIServer). Typically invoked from
  Services\VSphereService.ps1 (Invoke-EsxiManScanStigBatch), which replaces the
  former Ansible Phase 1 PowerShell block in main.yml.

.PARAMETER Server
  VIServer object or hostname string passed to Get-VMHost -Server.

.PARAMETER ProjectRoot
  Repository root (parent of Services). Defaults to the parent of this script's directory.

.PARAMETER DNSName
  Optional FQDN for checklist target_data; resolved from Server when omitted.

.PARAMETER ToolID
  Identifier prefix written into finding_details.
#>
param (
    [Parameter(Mandatory = $true)]
    [object]$Server,

    [string]$ProjectRoot = (Split-Path $PSScriptRoot -Parent),

    [string]$DNSName,

    [string]$ToolID = 'ESXI_STIG_SCANNER-1.0'
)

$ErrorActionPreference = 'Stop'

$script:ESXi80_STIGVersion = 'V2R3'
$script:ESXi80_latestBuild = '25067014'
$script:ESXi70_STIGVersion = 'V1R4'
$script:ESXi70_latestBuild = ''
$script:ESXi90_STIGVersion = 'V1R1'
$script:ESXi90_latestBuild = ''

$serverKey = if ($Server -is [string]) {
    $Server
}
elseif ($null -ne $Server.Name) {
    [string]$Server.Name
}
else {
    [string]$Server
}

if ([string]::IsNullOrWhiteSpace($DNSName)) {
    try {
        $DNSName = ([System.Net.Dns]::GetHostEntry($serverKey)).HostName.ToLower()
    }
    catch {
        $DNSName = $serverKey.ToLower()
    }
}

$script:vmhost = Get-VMHost -Server $Server | Select-Object -First 1
if (-not $script:vmhost) {
    throw "Get-VMHost returned no host for Server: $Server"
}

$script:esxcli = Get-EsxCli -VMHost $script:vmhost -V2
$script:advSettings = Get-AdvancedSetting -Entity $script:vmhost
$script:hostServices = $script:vmhost | Get-VMHostService
$script:vmkAdapters = $script:vmhost | Get-VMHostNetworkAdapter -VMKernel
try {
    $script:vSwitches = Get-VirtualSwitch -VMHost $script:vmhost -Standard -ErrorAction Stop
}
catch {
    $script:vSwitches = @()
}
$script:portGroups = Get-VirtualPortGroup -VMHost $script:vmhost
$script:version = $script:vmhost.Version.Replace('.', '').Substring(0, 2)

$vmhost = $script:vmhost
$esxcli = $script:esxcli
$advSettings = $script:advSettings
$hostServices = $script:hostServices
$vmkAdapters = $script:vmkAdapters
$vSwitches = $script:vSwitches
$portGroups = $script:portGroups

$logsDir = Join-Path $ProjectRoot 'Logs'
if (-not (Test-Path -LiteralPath $logsDir)) {
    New-Item -Path $logsDir -ItemType Directory | Out-Null
}
$script:logFilePath = Join-Path $logsDir ("ESXi_STIG_Scan_{0:yyyy-MM-dd}.log" -f (Get-Date))

function Write-Log {
    param (
        [string]$Component = 'Main',
        [string]$Level = 'INFO',
        [string]$Message = ''
    )
    $timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    Write-Host "[$timestamp] [$Component] [$Level] $Message"
    $line = "[$timestamp] [$Component] [$Level] $Message"
    $line | Out-File -FilePath $script:logFilePath -Append -Encoding UTF8
}

$rules = @()
switch ($script:version) {
    '70' {
        . (Join-Path $ProjectRoot 'Rules\ESXi70_Rules.ps1')
        $script:STIG_Version = "ESXi70_$script:ESXi70_STIGVersion"
    }
    '80' {
        . (Join-Path $ProjectRoot 'Rules\ESXi80_Rules.ps1')
        $script:STIG_Version = "ESXi80_$script:ESXi80_STIGVersion"
    }
    '90' {
        . (Join-Path $ProjectRoot 'Rules\ESXi90_Rules.ps1')
        $script:STIG_Version = "ESXi90_$script:ESXi90_STIGVersion"
    }
    default {
        Write-Log -Component 'Initialization' -Level 'ERROR' -Message "Unsupported ESXi version: $($script:version)"
        exit 1
    }
}

$blankPath = Join-Path $ProjectRoot (Join-Path 'Blank_Checklists' ("$($script:STIG_Version)_BlankChecklist.cklb"))
if (-not (Test-Path -LiteralPath $blankPath)) {
    throw "Blank CKLB not found: $blankPath"
}

$json = Get-Content -LiteralPath $blankPath -Raw -Encoding UTF8 | ConvertFrom-Json
$stigRoot = if ($json.stigs -is [System.Array]) { $json.stigs[0] } else { $json.stigs }
if (-not $stigRoot.rules) {
    throw 'CKLB stigs entry has no rules[] collection.'
}
$checklist_rules = $stigRoot.rules

$asset_data = $json.target_data
if ($null -eq $asset_data) {
    throw 'CKLB missing target_data.'
}
$asset_data.host_name = $DNSName.Split('.')[0]
$asset_data.ip_address = if ($script:vmkAdapters.IP.Count -gt 0) {
    $script:vmkAdapters.IP -join ','
}
else {
    [string]$script:vmkAdapters.IP
}
$asset_data.mac_address = if ($script:vmkAdapters.Mac.Count -gt 0) {
    $script:vmkAdapters.Mac -join ','
}
else {
    [string]$script:vmkAdapters.Mac
}
$asset_data.fqdn = $DNSName

Write-Log -Component 'Initialization' -Level 'INFO' -Message "Tool ID: $ToolID"
Write-Log -Component 'Initialization' -Level 'INFO' -Message "STIG Version: $($script:STIG_Version)"
Write-Log -Component 'Initialization' -Level 'INFO' -Message "$($rules.Count) rules loaded"
Write-Log -Component 'Initialization' -Level 'INFO' -Message "Target Server: $serverKey"
Write-Log -Component 'Initialization' -Level 'DEBUG' -Message 'Starting Scan'

foreach ($rule in $rules) {
    $result = & $rule.Command
    $checklist_rule = $checklist_rules | Where-Object { $_.group_id -eq $rule.VULN_ID } | Select-Object -First 1
    if ($null -eq $checklist_rule) {
        Write-Log -Component 'Rule Check' -Level 'WARN' -Message "CKLB has no rule for $($rule.VULN_ID); skipping."
        continue
    }

    $checklist_rule.finding_details = "$ToolID`n`nCommand: $($rule.Command)`n`nExpected Result: $($rule.PassResult)`n`nActual Result: $result"

    if ($result -match 'Override') {
        $checklist_rule.overrides = $rule.Override
        $checklist_rule.severity = $rule.Severity
        $checklist_rule.status = $rule.Status
        if ($rule.FailComments -is [scriptblock]) {
            $checklist_rule.comments = & $rule.FailComments $result
        }
        else {
            $checklist_rule.comments = $rule.FailComments
        }
        continue
    }

    if (($result -eq $rule.PassResult) -or ($result -match $rule.PassResult)) {
        $checklist_rule.status = 'not_a_finding'
        if ($rule.PassComments) {
            $checklist_rule.comments = $rule.PassComments
        }
        Write-Log -Component 'Rule Check' -Level 'DEBUG' -Message "PASS: $($rule.VULN_ID) - $($rule.STIG_ID)"
    }
    elseif ($result -eq 'NotApplicable') {
        $checklist_rule.status = 'not_applicable'
        if ($rule.NAComments) {
            $checklist_rule.comments = $rule.NAComments
        }
        Write-Log -Component 'Rule Check' -Level 'DEBUG' -Message "N/A: $($rule.VULN_ID) - $($rule.STIG_ID)"
    }
    elseif ($rule.Status -eq 'NotAFinding') {
        $checklist_rule.status = 'not_a_finding'
    }
    else {
        $checklist_rule.status = 'open'
        Write-Log -Component 'Rule Check' -Level 'DEBUG' -Message "FAIL: $($rule.VULN_ID) - $($rule.STIG_ID)"
        if ($rule.FailComments -is [scriptblock]) {
            $checklist_rule.comments = & $rule.FailComments $result
        }
        else {
            $checklist_rule.comments = $rule.FailComments
        }
    }
}

$outDir = Join-Path $ProjectRoot 'Completed_Checklists'
if (-not (Test-Path -LiteralPath $outDir)) {
    New-Item -Path $outDir -ItemType Directory | Out-Null
}

$hostSafe = ($DNSName.Split('.')[0] -replace '[^\w\-\.]', '_')
$output = Join-Path $outDir ('{0}_{1}_{2:yyyyMMdd_HHmmss}.cklb' -f $hostSafe, $script:STIG_Version, (Get-Date))
$jsonOut = $json | ConvertTo-Json -Depth 100
[System.IO.File]::WriteAllText($output, $jsonOut, [System.Text.UTF8Encoding]::new($false))

Write-Log -Component 'Completion' -Level 'INFO' -Message "Scan complete. Checklist saved to: $output"
Write-Output $output
