#Requires -Version 5.1
<#
.SYNOPSIS
  Connects with PowerCLI, stops TSM-SSH on all connected hosts, disconnects.

.DESCRIPTION
  Matches the Ansible "Disable SSH" task in main.yml without running the STIG scan.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string[]]$EsxiHostIp,

    [pscredential]$Credential,

    [string]$Username
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Services\VSphereService.ps1')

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
    Stop-EsxiManScanSshOnConnectedHosts
}
finally {
    Disconnect-VIServer -Server * -Confirm:$false -ErrorAction SilentlyContinue
}
