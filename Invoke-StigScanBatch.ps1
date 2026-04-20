#Requires -Version 5.1
<#
.SYNOPSIS
  Non-Ansible entry point: PowerCLI connect + per-host CKLB scan (calls Services\VSphereService.ps1).

.EXAMPLE
  $env:PASSWORD = '<root password>'
  .\Invoke-StigScanBatch.ps1 -EsxiHostIp @('esxi01.lab.local','esxi02.lab.local') -EnableSshForShellChecks

.EXAMPLE
  .\Invoke-StigScanBatch.ps1 -EsxiHostIp 'esxi01' -Credential (Get-Credential) -EnableSshForShellChecks -DisableSshAfterScan
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string[]]$EsxiHostIp,

    [pscredential]$Credential,

    [string]$Username,

    [string]$ProjectRoot = $PSScriptRoot,

    [switch]$EnableSshForShellChecks,

    [switch]$DisableSshAfterScan
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Services\VSphereService.ps1')
Invoke-EsxiManScanStigBatch @PSBoundParameters
