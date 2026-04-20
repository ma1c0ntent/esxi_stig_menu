#Requires -Version 5.1
<#
.SYNOPSIS
  PowerCLI session helpers (replaces the inline pwsh blocks from tasks/main.yml).

.DESCRIPTION
  Import Vcf.PowerCLI, apply Set-PowerCLIConfiguration, connect to one or more ESXi
  endpoints, optionally start TSM-SSH on all connected hosts, run Services\ScanEngine.ps1
  per VIServer session, optionally stop SSH, then disconnect.
#>

$script:EsxiManScanDefaultProjectRoot = Split-Path $PSScriptRoot -Parent

function Import-EsxiManScanPowerCLI {

    $loaded = $false

    if (Get-Module -ListAvailable -Name 'Vcf.PowerCLI' -ErrorAction SilentlyContinue | Select-Object -First 1) {
        Import-Module -Name 'Vcf.PowerCLI' -Verbose:$false -ErrorAction Stop
        $loaded = $true
    }
    
    if (-not $loaded) {
        throw 'Install Vcf.PowerCLI before running Invoke-EsxiManScanStigBatch.'
    }
    if (Get-Variable -Name PSStyle -Scope Global -ErrorAction SilentlyContinue) {
        $PSStyle.OutputRendering = [System.Management.Automation.OutputRendering]::PlainText
    }
    Set-PowerCLIConfiguration -Scope User -ParticipateInCEIP $false -Confirm:$false | Out-Null
    Set-PowerCLIConfiguration -Scope User -InvalidCertificateAction Ignore -Confirm:$false | Out-Null
    Set-PowerCLIConfiguration -Scope User -DefaultVIServerMode Multiple -Confirm:$false | Out-Null
}

function Start-EsxiManScanSshOnConnectedHosts {
    foreach ($vh in Get-VMHost) {
        $ssh = Get-VMHostService -VMHost $vh | Where-Object { $_.Key -eq 'TSM-SSH' }
        if ($ssh) {
            Start-VMHostService -HostService $ssh -Confirm:$false -ErrorAction SilentlyContinue
        }
    }
}

function Stop-EsxiManScanSshOnConnectedHosts {
    foreach ($vh in Get-VMHost) {
        $ssh = Get-VMHostService -VMHost $vh | Where-Object { $_.Key -eq 'TSM-SSH' }
        if ($ssh) {
            Stop-VMHostService -HostService $ssh -Confirm:$false -ErrorAction SilentlyContinue
        }
    }
}

function Invoke-EsxiManScanStigBatch {
    <#
    .PARAMETER EsxiHostIp
      One or more hostnames or IPs (same values passed to Connect-VIServer -Server).
    .PARAMETER Credential
      PSCredential for ESXi (typically root). If omitted, uses $env:PASSWORD with -Username.
    .PARAMETER Username
      Used only when -Credential is not supplied (default: root).
    .PARAMETER ProjectRoot
      Repository root (folder containing Services, Rules, Blank_Checklists).
    .PARAMETER EnableSshForShellChecks
      Starts TSM-SSH on each connected host before scanning (matches main.yml Phase 1).
    .PARAMETER DisableSshAfterScan
      Stops TSM-SSH after scanning (matches main.yml disable_ssh task).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$EsxiHostIp,

        [pscredential]$Credential,

        [string]$Username = 'root',

        [string]$ProjectRoot = $script:EsxiManScanDefaultProjectRoot,

        [switch]$EnableSshForShellChecks,

        [switch]$DisableSshAfterScan
    )

    $ErrorActionPreference = 'Stop'
    $scanEngine = Join-Path $ProjectRoot 'Services\ScanEngine.ps1'
    if (-not (Test-Path -LiteralPath $scanEngine)) {
        throw "ScanEngine not found: $scanEngine"
    }

    if (-not $Credential) {
        $plain = [Environment]::GetEnvironmentVariable('PASSWORD', 'Process')
        if ([string]::IsNullOrWhiteSpace($plain)) {
            throw 'Provide -Credential or set environment variable PASSWORD.'
        }
        $sec = ConvertTo-SecureString -String $plain -AsPlainText -Force
        $Credential = [pscredential]::new($Username, $sec)
    }

    Import-EsxiManScanPowerCLI
    $null = Connect-VIServer -Server $EsxiHostIp -Credential $Credential -ErrorAction Stop
    try {
        if ($EnableSshForShellChecks) {
            Start-EsxiManScanSshOnConnectedHosts
        }
        foreach ($vis in @($global:DefaultVIServers)) {
            & $scanEngine -Server $vis -ProjectRoot $ProjectRoot
        }
    }
    finally {
        if ($DisableSshAfterScan) {
            Stop-EsxiManScanSshOnConnectedHosts
        }
        Disconnect-VIServer -Server * -Confirm:$false -ErrorAction SilentlyContinue
    }
}
