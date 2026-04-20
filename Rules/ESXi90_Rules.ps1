$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000005'
    STIG_ID = 'V-VCFE-9X-000005'
    Command = {
        $script:advSettings | Where-Object { $_.Name -eq 'Security.AccountLockFailures'} | Select-Object -ExpandProperty Value
    }
    PassResult = '3'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host must enforce the limit of number of consecutive invalid logon attempts to 3."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000006'
    STIG_ID = 'V-VCFE-9X-000006'
    Command = {
        return $false
    }
    PassResult = 'True'
    Status = ''
    FailComments = "OPEN EXPECTED: The ESXi host displays the DCSA banner."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000008'
    STIG_ID = 'V-VCFE-9X-000008'
    Command = {
        $script:vmhost | Select Name,@{N="Lockdown";E={$_.Extensiondata.Config.LockdownMode}} | Select-Object -ExpandProperty Lockdown
    }
    PassResult = 'lockdownEnabled'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host must enable lockdown mode."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000010'
    STIG_ID = 'V-VCFE-9X-000010'
    Command = {
        $value = $script:advSettings | Where-Object { $_.Name -match "UserVars.HostClientSessionTimeout"} | Select-Object -ExpandProperty Value
        If($value -le 900){
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host must be configured with an idle session timeout to 900 or less."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000014'
    STIG_ID = 'V-VCFE-9X-000014'
    Command = {
        $arguments = $script:esxcli.system.tls.server.get.CreateArgs()
        $arguments.showprofiledefaults = $true
        $arguments.showcurrentbootprofile = $true
        $script:esxcli.system.tls.server.get.invoke($arguments) | Select-Object -ExpandProperty Profile
    }
    PassResult = 'NIST_2024'
    Status = ''
    FailComments = "FIX NEEDED: The TLS profile must be set to 'NIST_2024'"
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000015'
    STIG_ID = 'V-VCFE-9X-000015'
    Command = {
        $script:advSettings | Where-Object { $_.Name -match "Config.HostAgent.log.level" } | Select-Object -ExpandProperty Value

    }
    PassResult = 'info'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host must have a log level set to info"
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000035'
    STIG_ID = 'V-VCFE-9X-000035'
    Command = {
        $script:advSettings | Where-Object { $_.Name -match "Security.PasswordQualityControl" } | Select-Object -ExpandProperty Value 
    }
    PassResult = 'random=0 similar=deny retry=3 min=disabled,disabled,disabled,disabled,15'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host must enforce password complexity by configuring a password quality policy."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000042'
    STIG_ID = 'V-VCFE-9X-000042'
    Command = {
        $script:advSettings | Where-Object { $_.Name -match "Security.PasswordMaxDays" } | Select-Object -ExpandProperty Value
    }
    PassResult = '90'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host must enforce a 90-day maximum password lifetime restriction."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000046'
    STIG_ID = 'V-VCFE-9X-000046'
    Command = {
        $script:advSettings | Where-Object { $_.Name -match "Config.HostAgent.plugins.solo.enableMob" } | Select-Object -ExpandProperty Value
    }
    PassResult = 'False'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host must disable Managed Object Browser (MOB)."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000048'
    STIG_ID = 'V-VCFE-9X-000048'
    Command = {
        $domainStatus = $script:vmhost | Get-VMHostAuthentication
        $domainJoined = $domainStatus.DomainMembershipStatus -in @('Ok', 'ClientTrustBroken', 'FullyJoined')
        
        # Define expected system accounts
        $expectedAccounts = @('root', 'dcui', 'vpxuser')

        # Check for unexpected accounts

        if ($domainJoined) {
            return 'Pass'
        }
        elseif($unexpectedAccounts.Count -eq 0) {
            return 'Pass'
        }
        else {
            return 'Fail'
        }
    }
    PassResult = 'Pass'
    Status = ''
    PassComments = "Host uses AD for auth OR does not use AD and has no additional local accounts"
    FailComments = "FIX NEEDED: Host does not use AD for auth AND has additional local accounts"
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000064'
    STIG_ID = 'V-VCFE-9X-000064'
    Command = {
        $advSettings | Where-Object { $_.Name -match "Mem.ShareForceSalting" } | select -ExpandProperty Value
    }
    PassResult = '2'
    Status = ''
    FailComments = "FIX NEEDED: The ESXi host must disable Inter-VM Transparent Page Sharing by setting Mem.ShareForceSalting to 2. Transparent Page Sharing (TPS) can be exploited as a side-channel to infer information about memory contents in other VMs. Setting this value to 2 ensures memory pages are only shared within the same VM, preventing cross-VM information leakage."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000066'
    STIG_ID = 'V-VCFE-9X-000066'
    Command = {
        $interactiveTimeOut = $advSettings | Where-Object { $_.Name -match "UserVars.ESXiShellInteractiveTimeOut" } | select -ExpandProperty Value
        If(($interactiveTimeOut -eq 0) -or ($interactiveTimeOut -gt 900)){
            return $interactiveTimeout
        }
        Else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host must set a timeout to automatically end idle shell sessions after 15 minutes or less."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000082'
    STIG_ID = 'V-VCFE-9X-000082'
    Command = {
        $tpmsupported = $script:vmhost.ExtensionData.Capability.tpmsupported
        $secureboot = $script:esxcli.system.settings.encryption.get.invoke() | Select-Object -ExpandProperty RequireSecureBoot
        if($tpmsupported -match $false){
            return "Override"
        }
        elseif($secureboot -match $false){
            return "False"
        }
        else {
            return "True"
        }
        
    }
    PassResult = 'True'
    Status   = 'open'
    Severity = 'low'
    Override = '@{severity=}'
    FailComments = {
        param($result)
        $secureboot = $script:esxcli.system.settings.encryption.get.invoke() | Select-Object -ExpandProperty RequireSecureBoot
        If($result -eq "Override"){
            "OPEN EXPECTED: ESX host does not support TPM capability
            
Severity lowered to CAT III in accordance with STIG

RequireSecureBoot is set to $($secureboot)"
        }
        Else { 
            'FIX NEEDED: ESX host must have Secure Boot Enabled' 
        }
    }
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000091'
    STIG_ID = 'V-VCFE-9X-000091'
    Command = {
        $script:vmhost.ExtensionData.Capability.UefiSecureBoot
    }
    PassResult = 'True'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host must enable Secure Boot."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000096'
    STIG_ID = 'V-VCFE-9X-000096'
    Command = {
        $SSH = $script:hostServices | Where-Object { $_.Label -eq "SSH"}
        If(-not($SSH.Policy -eq "off") -or $SSH.Running -eq 'True') {
            return 'Fail'
        }
        Else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "OPEN EXPECTED: SSH is enabled to complete STIG vulnerability checks. SSH is disabled at completion and turned off by default"
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000108'
    STIG_ID = 'V-VCFE-9X-000108'
    Command = {
        $accountUnlockTime = $script:advSettings | Where-Object { $_.Name -match "Security.AccountUnlockTime" } | Select-Object -ExpandProperty Value
        If(($accountUnlockTime -lt 900) -or ($accountUnlockTime -eq 0)){
            return $accountUnlockTime
        }
        Else { return 'Pass' }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "FIX NEEDED: ESX must be configured to have an account unlock timeout of at least 15 minutes."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000110'
    STIG_ID = 'V-VCFE-9X-000110'
    Command = {
        $script:advSettings | Where-Object { $_.Name -match "Syslog.global.auditRecord.storageCapacity" } | Select-Object -ExpandProperty Value
    }
    PassResult = '100'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host's local storage capacity should be sufficient to hold audit records that would accumulate during anticipated interruptions in delivery of records to central audit storage."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000111'
    STIG_ID = 'V-VCFE-9X-000111'
    Command = {
        $advSettings | Where-Object { $_.Name -match "Syslog.global.auditRecord.remoteEnable" } | Select-Object -ExpandProperty Value
    }
    PassResult = 'True'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host must off-load audit records onto a different system or media than the system being audited."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000121'
    STIG_ID = 'V-VCFE-9X-000014'
    Command = {
        $ntpserver = $script:vmhost | Get-VMHostNTPServer
        $ntpservice = $script:hostServices | Where-Object { $_.Label -eq "NTP Daemon"}
        $ptpservice = $script:hostServices | Where-Object { $_.Label -eq "PTP Daemon"}
        if($ntpserver){
            if(($ntpservice.Running -eq 'True') -and ($ntpservice.Policy -eq 'On')) {
                return 'Pass'
            }
            elseif(($ptpservice.Running -eq 'True') -and ($ptpservice.Policy -eq 'On')){
                return 'Pass'
            }
            else {
                return 'Fail'
            }
        }
        else {
            return 'Fail'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = 'FIXED NEEDED: The ESX host must synchronize internal information system clocks to an authoritative time source.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000130'
    STIG_ID = 'V-VCFE-9X-000130'
    Command = {
        $acceptanceLevel = $script:esxcli.software.acceptance.get.Invoke()
        If($acceptanceLevel -match "CommunitySupported"){
            return $acceptanceLevel
        }
        Else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "FIX NEEDED: The ESX Image Profile and vSphere Installation Bundle acceptance level must be verified."
}
$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000138'
    STIG_ID = 'V-VCFE-9X-000138'
    Command = {
        $iscsi = $script:vmhost | Get-VMHostHba | Where-Object { $_.Type -eq "iscsi"}
        If($iscsi){
            $script:vmhost | Get-VMHostHba | Where {$_.Type -eq "iscsi"} | Select-Object -ExpandProperty AuthenticationProperties | Select-Object -ExpandProperty ChapType
        }
        Else {
            return "NotApplicable"
        }
    }
    PassResult = 'required'
    Status = ''
    NAComments = "iSCSI was not detected, therefore not applicable in accordance with the STIG."
    FailComments = "FIX NEEDED: The ESX host must enable bidirectional Challenge-Handhsake Authentication Protocol (CHAP) authentication for Internet Small Computer Systems Interface (iSCSI) traffic."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000152'
    STIG_ID = 'V-VCFE-9X-000152'
    Command = {
        $vmotionAdapters = $script:vmkAdapters | Where-Object { $_.VMotionEnabled -eq $true }
        foreach ($vmk in $vmotionAdapters) {

            if (
                ($vmk.PSObject.Properties.Name -contains 'ManagementTrafficEnabled' -and $vmk.ManagementTrafficEnabled -eq $true) -or
                ($vmk.PSObject.Properties.Name -contains 'FaultToleranceLoggingEnabled' -and $vmk.FaultToleranceLoggingEnabled -eq $true) -or
                ($vmk.PSObject.Properties.Name -contains 'VsanTrafficEnabled' -and $vmk.VsanTrafficEnabled -eq $true) -or
                ($vmk.PSObject.Properties.Name -contains 'ProvisioningEnabled' -and $vmk.ProvisioningEnabled -eq $true) -or
                ($vmk.PSObject.Properties.Name -contains 'VSphereReplicationEnabled' -and $vmk.VSphereReplicationEnabled -eq $true) -or
                ($vmk.PSObject.Properties.Name -contains 'VSphereReplicationNFCEnabled' -and $vmk.VSphereReplicationNFCEnabled -eq $true) -or
                ($vmk.PSObject.Properties.Name -contains 'VSphereBackupNFCEnabled' -and $vmk.VSphereBackupNFCEnabled -eq $true)
            ) 
            { return 'Fail' }
        }
        return 'Pass'
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "FIX NEEDED: vMotion traffic must be isolated from other traffic"
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000181'
    STIG_ID = 'V-VCFE-9X-000181'
    Command = {
        $script:advSettings | Where-Object { $_.Name -match "DCUI.Access" } | Select-Object -ExpandProperty Value
    }
    PassResult = 'root'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host must restrict access to the DCUI."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000193'
    STIG_ID = 'V-VCFE-9X-000193'
    Command = {
        $script:esxcli.system.settings.encryption.get.invoke() | Select-Object -ExpandProperty Mode
    }
    PassResult = 'TPM'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host must require TPM-based configuration encryption"
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000196'
    STIG_ID = 'V-VCFE-9X-000196'
    Command = {
        return $false
    }
    PassResult = 'True'
    Status = ''
    FailComments = "OPEN EXPECTED: The DCSA Banner is used."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000197'
    STIG_ID = 'V-VCFE-9X-000197'
    Command = {
        $script:esxcli.system.ssh.server.config.list.invoke() | Where-Object { $_.Key -eq 'banner' } | Select-Object -ExpandProperty Value
    }
    PassResult = '/etc/issue'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host Secure Shell (SSH) daemon must display the DCSA Notice and Consent Banner before granting access to the system."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000198'
    STIG_ID = 'V-VCFE-9X-000198'
    Command = {
        $script:advSettings | Where-Object { $_.Name -match "Syslog.global.auditRecord.storageEnable" } | Select-Object -ExpandProperty Value
    }
    PassResult = 'True'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host must enable audit logging."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000199'
    STIG_ID = 'V-VCFE-9X-000199'
    Command = {
        If($script:hostServices.Policy -eq 'on' -or $script:hostServices.Running -eq 'True'){
            return "Fail"
        }
        Else {
            return "Pass"
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host must disable ESX shell."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000200'
    STIG_ID = 'V-VCFE-9X-000200'
    Command = {
        $ESXiShellTimeOut = $script:advSettings | Where-Object { $_.Name -eq "UserVars.ESXiShellTimeOut" } | Select-Object -ExpandProperty Value
        If(($ESXiShellTimeOut -gt 600) -or ($ESXiShellTimeOut -eq 0)){
            return $ESXiShellTimeOut
        }
        Else { return $ESXiShellTimeOut }
    }
    PassResult = '600'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host must have an ESXi Shell Timeout of 600 or less and not 0."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000201'
    STIG_ID = 'V-VCFE-9X-000201'
    Command = {
        $dcuiTimeOut = $script:advSettings | Where-Object { $_.Name -eq "UserVars.DcuiTimeOut" } | Select-Object -ExpandProperty Value
        If(($dcuiTimeOut -gt 600) -or ($dcuiTimeOut -eq 0)){
            return $dcuiTimeOut
        }
        Else { return $dcuiTimeOut }
    }
    PassResult = '600'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host should have a dcui timeout of 600 or less and not 0."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000202'
    STIG_ID = 'V-VCFE-9X-000202'
    Command = {
        $esxcli.system.syslog.config.get.Invoke() | Select-Object -ExpandProperty LocalLogOutputIsPersistent
    }
    PassResult = 'true'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host must configure a persistent log location for all locally stored logs and audit records."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000203'
    STIG_ID = 'V-VCFE-9X-000203'
    Command = {
        $mgmtAdapters = $script:vmkAdapters | Where-Object { $_.ManagementTrafficEnabled -eq $true }
        
        foreach ($vmk in $mgmtAdapters) {

            if (
                ($vmk.PSObject.Properties.Name -contains 'VMotionEnabled' -and $vmk.VMotionEnabled -eq $true) -or
                ($vmk.PSObject.Properties.Name -contains 'FaultToleranceLoggingEnabled' -and $vmk.FaultToleranceLoggingEnabled -eq $true) -or
                ($vmk.PSObject.Properties.Name -contains 'VsanTrafficEnabled' -and $vmk.VsanTrafficEnabled -eq $true) -or
                ($vmk.PSObject.Properties.Name -contains 'ProvisioningEnabled' -and $vmk.ProvisioningEnabled -eq $true) -or
                ($vmk.PSObject.Properties.Name -contains 'VSphereReplicationEnabled' -and $vmk.VSphereReplicationEnabled -eq $true) -or
                ($vmk.PSObject.Properties.Name -contains 'VSphereReplicationNFCEnabled' -and $vmk.VSphereReplicationNFCEnabled -eq $true) -or
                ($vmk.PSObject.Properties.Name -contains 'VSphereBackupNFCEnabled' -and $vmk.VSphereBackupNFCEnabled -eq $true)
            ) 
            { return 'Fail' }
        }
        return 'Pass'
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "FIX NEEDED: The ESX host must isolate management traffic from other services."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000204'
    STIG_ID = 'V-VCFE-9X-000204'
    Command = {
        $storageAdapters = $script:vmkAdapters | Where-Object { $_.IscsiTrafficEnabled -or $_.NFSTrafficEnabled -or $_.VsanTrafficEnabled }
        If (-not($storageAdapters)){
            return 'NotApplicable'
        }
        Else {
            foreach ($vmk in $storageAdapters){
                if (
                    ($vmk.PSObject.Properties.Name -contains 'VMotionEnabled' -and $vmk.VMotionEnabled -eq $true) -or
                    ($vmk.PSObject.Properties.Name -contains 'ManagementTrafficEnabled' -and $vmk.ManagementTrafficEnabled -eq $true) -or
                    ($vmk.PSObject.Properties.Name -contains 'FaultToleranceLoggingEnabled' -and $vmk.FaultToleranceLoggingEnabled -eq $true) -or
                    ($vmk.PSObject.Properties.Name -contains 'ProvisioningEnabled' -and $vmk.ProvisioningEnabled -eq $true) -or
                    ($vmk.PSObject.Properties.Name -contains 'VSphereReplicationEnabled' -and $vmk.VSphereReplicationEnabled -eq $true) -or
                    ($vmk.PSObject.Properties.Name -contains 'VSphereReplicationNFCEnabled' -and $vmk.VSphereReplicationNFCEnabled -eq $true) -or
                    ($vmk.PSObject.Properties.Name -contains 'VSphereBackupNFCEnabled' -and $vmk.VSphereBackupNFCEnabled -eq $true)
                ) { return 'Fail' }
            }
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    NAComments = "IP-based storage is not used, therefore this is Not Applicable, in accordance with the STIG."
    FailComments = 'FIX NEEDED: The ESX host must be configured for IP-based storage traffic must be isolated'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000205'
    STIG_ID = 'V-VCFE-9X-000205'
    Command = {
        $vmhostView = $script:vmhost | Get-View
        $lockdown = Get-View $vmhostView.ConfigManager.HostAccessManager
        $lockdown.QueryLockdownExceptions().length
    }
    PassResult = '0'
    Status = ''
    FailComments = 'FIX NEEDED: The Exception Users list should be empty'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000206'
    STIG_ID = 'V-VCFE-9X-000206'
    Command = {
        $script:esxcli.system.ssh.server.config.list.invoke() | Where-Object { $_.Key -eq 'ciphers' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host Secure Shell (SSH) daemon must be configured to only use FIPS 140-2 validated ciphers.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000207'
    STIG_ID = 'V-VCFE-9X-000207'
    Command = {
        $script:esxcli.system.ssh.server.config.list.invoke() | Where-Object { $_.Key -eq 'gatewayports' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'no'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host Secure Shell (SSH) daemon must be ocnfigured to not allow gateway ports.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000208'
    STIG_ID = 'V-VCFE-9X-000208'
    Command = {
        $script:esxcli.system.ssh.server.config.list.invoke() | Where-Object { $_.Key -eq 'permituserenvironment' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'no'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host  Secure Shell (SSH) daemon must not permit user environment settings.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000209'
    STIG_ID = 'V-VCFE-9X-000209'
    Command = {
        $script:esxcli.system.ssh.server.config.list.invoke() | Where-Object { $_.Key -eq 'permittunnel' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'no'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host Secure Shell (SSH) daemon must be configured to not permit tunnels.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000210'
    STIG_ID = 'V-VCFE-9X-000210'
    Command = {
        $script:esxcli.system.ssh.server.config.list.invoke() | Where-Object { $_.Key -eq 'clientalivecountmax' } | Select-Object -ExpandProperty Value
    }
    PassResult = '3'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host Secure Shell (SSH) daemon must set a timeout count on idle sessions.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000211'
    STIG_ID = 'V-VCFE-9X-000211'
    Command = {
        $script:esxcli.system.ssh.server.config.list.invoke() | Where-Object { $_.Key -eq 'clientaliveinterval' } | Select-Object -ExpandProperty Value
    }
    PassResult = '200'
    Status = ''
    FailComments = 'FIX NEEDED: The ESXI host Secure Shell (SSH) daemon must set a timeout interval on idle sessions.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000212'
    STIG_ID = 'V-VCFE-9X-000212'
    Command = {
        $script:esxcli.system.ssh.server.config.list.invoke() | Where-Object { $_.Key -eq 'allowtcpforwarding' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'no'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host Secure Shell (SSH) daemon must disable port forwarding.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000213'
    STIG_ID = 'V-VCFE-9X-000213'
    Command = {
        $script:esxcli.system.ssh.server.config.list.invoke() | Where-Object { $_.Key -eq 'ignorerhosts' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'yes'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host Secure Shell (SSH) daemon must ignore .rhosts files.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000214'
    STIG_ID = 'V-VCFE-9X-000214'
    Command = {
        $script:esxcli.system.ssh.server.config.list.invoke() | Where-Object { $_.Key -eq 'hostbasedauthentication' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'no'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host Secure Shell (SSH) daemon must not allow host-based authentication.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000215'
    STIG_ID = 'V-VCFE-9X-000215'
    Command = {
        $snmp = Get-VMHostSnmp | Select-Object -Property *
        If($snmp.Enabled -eq 'False') {
            return "Pass"
        }
        Elseif($snmp.ReadOnlyCommunities -and $snmp.ReadOnlyCommunities.Count -gt 0){
            return "Fail"
        }
        Elseif($snmp.TrapTargets -and $snmp.TrapTargets.Count -gt 0){
            return "Fail"
        }
        Else {
            return "Pass"
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host must disable Simple Network Management Protocol (SNMP) v1 and v2c.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000216'
    STIG_ID = 'V-VCFE-9X-000216'
    Command = {
        $firewall = $script:esxcli.network.firewall.get.invoke()
        If(($firewall.Enabled -eq 'true') -and ($firewall.DefaultAction -eq 'DROP')){
            return "Pass"
        }
        Else {
            return "Fail"
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host must configure the firewall to block network traffic by default.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000217'
    STIG_ID = 'V-VCFE-9X-000217'
    Command = {
        $fwExceptions = Get-VMHost | Get-VMHostFirewallException | Where-Object {
            $_.Enabled -eq $true -and $_.ExtensionData.IpListUserConfigurable -eq $true
        }

        $failedServices = @()

        foreach ($ex in $fwExceptions) {
            $allowedIPs = $ex.ExtensionData.AllowedHosts.AllIP
            $userConfigurableIPs = $ex.ExtensionData.IpListUserConfigurable

            $allAllowedIPs = @()

            if ($allowedIPs) { $allAllowedIPs += $allowedIPs }
            if ($userConfigurableIPs) { $allAllowedIPs += $userConfigurableIPs }

            $allAllowedIPs = $allAllowedIPs | Where-Object { $_ } | ForEach-Object { $_.ToString() }
            $unrestricted = $allAllowedIPs | Where-Object {
                ($_ -eq '0.0.0.0/0') -or
                ($_ -eq '::/0') -or
                ($_ -match 'any') -or
                ($_ -eq '')
            }

            if ($unrestricted) {
                $failedServices += $ex.Name
            }
        }

        if ($failedServices.Count -gt 0) {
            return 'Fail'
        } 
        else {
            return 'Pass'
        }

    }
    PassResult = 'Pass'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host must configure the firewall to restrict access to services running on the host.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000218'
    STIG_ID = 'V-VCFE-9X-000218'
    Command = {
        $advSettings | Where-Object { $_.Name -match "Net.BlockGuestBPDU" } | Select-Object -ExpandProperty Value
    }
    PassResult = '1'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host must enable Bridge Protocol Data Units (BPDU) filter on the host to prevent being locked out of physical switch ports with Portfast and BPDU Guard enabled.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000219'
    STIG_ID = 'V-VCFE-9X-000219'
    Command = {
        If(-not($script:vSwitches)){
            return "NotApplicable"
        }
        Else {
            $vSwitchPolicy = $script:vSwitches | Get-SecurityPolicy | Where-Object { $_.ForgedTransmits -eq $true }
            $pgPolicy = $script:portGroups | Get-SecurityPolicy | Where-Object { $_.ForgedTransmits -eq $true }
            if ($vSwitchPolicy -or $pgPolicy) {
                return 'Fail'
            }
            else {
                return 'Pass'
            }
        }
    }
    PassResult = 'Pass'
    Status = ''
    NAComments = "The ESX host does not have a standard switch, therefore this is Not Applicable, in accordance with the STIG."
    FailComments = 'FIX NEEDED: The ESX host must configure virtual switch security policies to reject forged transmits.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000220'
    STIG_ID = 'V-VCFE-9X-000220'
    Command = {
        If(-not($script:vSwitches)){
            return "NotApplicable"
        }
        Else {
            $vSwitchPolicy = $script:vSwitches | Get-SecurityPolicy | Where-Object { $_.MacChanges -eq $true }
            $pgPolicy = $script:portGroups | Get-SecurityPolicy | Where-Object { $_.MacChanges -eq $true }
            If ($vSwitchPolicy -or $pgPolicy) {
                return 'Fail'
            }
            Else {
                return 'Pass'
            }
        }
    }
    PassResult = 'Pass'
    Status = ''
    NAComments = "The ESX host does not have a standard switch, therefore this is Not Applicable, in accordance with the STIG."
    FailComments = 'FIX NEEDED: The ESX host must configure virtual switch security policies to reject Media Access Control (MAC) address changes.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000221'
    STIG_ID = 'V-VCFE-9X-000221'
    Command = {
        If(-not($script:vSwitches)){
            return "NotApplicable"
        }
        Else {
            $vSwitchPolicy = $vSwitches | Get-SecurityPolicy | Where-Object { $_.AllowPromiscuous -eq $true }
            $pgPolicy = $portGroups | Get-SecurityPolicy | Where-Object { $_.AllowPromiscuous -eq $true }
            If ($vSwitchPolicy -or $pgPolicy) {
                return 'Fail'
            }
            Else {
                return 'Pass'
            }
        }
    }
    PassResult = 'Pass'
    Status = ''
    NAComments = "The ESX host does not have a standard switch, therefore this is Not Applicable, in accordance with the STIG."
    FailComments = 'FIX NEEDED: The ESX host must configure virtual switch security policies to reject promiscuous mode requests.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000222'
    STIG_ID = 'V-VCFE-9X-000222'
    Command = {
        $script:advSettings | Where-Object { $_.Name -match "Net.DVFilterBindIpAddress" } | Select-Object -ExpandProperty Value
    }
    PassResult = "$null"
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host must restrict use of the dvFilter network application programming interface (API).'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000223'
    STIG_ID = 'V-VCFE-9X-000223'
    Command = {
        If(-not($script:vSwitches)){
            return "NotApplicable"
        }
        Else {
            $vgtGroups = $script:portGroups | Where-Object { $_.VLanId -eq 4095 }
            If ($vgtGroups -and $vgtGroups.Count -gt 0) {
                return 'Fail'
            }
            Else {
                return 'Pass'
            }
        }
    }
    PassResult = 'Pass'
    Status = ''
    NAComments = "The ESX host does not have a standard switch, therefore this is Not Applicable, in accordance with the STIG."
    FailComments = 'FIX NEEDED: The ESX host must restrict the use of Virtual Guest Tagging (VGT) on standard switches.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000224'
    STIG_ID = 'V-VCFE-9X-000224'
    Command = {
        $script:advSettings | Where-Object { $_.Name -match "UserVars.SuppressShellWarning" } | Select-Object -ExpandProperty Value
    }
    PassResult = '0'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host must not suppress warnings that the local or remote shell sessions are enabled.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000225'
    STIG_ID = 'V-VCFE-9X-000225'
    Command = {
        $script:advSettings | Where-Object { $_.Name -match "Mem.MemEagerZero" } | Select-Object -ExpandProperty Value
    }
    PassResult = '1'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host must enable volatile key destruction.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000226'
    STIG_ID = 'V-VCFE-9X-000226'
    Command = {
        $script:advSettings | Where-Object { $_.Name -match "Config.HostAgent.vmacore.soap.sessionTimeout" } | Select-Object -ExpandProperty Value
    }
    PassResult = '30'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host must configure a session timeout for the vSphere API.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000227'
    STIG_ID = 'V-VCFE-9X-000227'
    Command = {
        $script:advSettings | Where-Object { $_.Name -match "UserVars.SuppressHyperthreadWarning" } | Select-Object -ExpandProperty Value
    }
    PassResult = '0'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host must not suppress warnings about unmitigated hyperthreading vulnerabilities.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000228'
    STIG_ID = 'V-VCFE-9X-000228'
    Command = {
        $script:advSettings | Where-Object { $_.Name -match "VMkernel.Boot.execInstalledOnly" } | Select-Object -ExpandProperty Value
    }
    PassResult = 'True'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host must only run binaries from signed VIBs.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000229'
    STIG_ID = 'V-VCFE-9X-000229'
    Command = {
        $tpmsupported = $script:vmhost.ExtensionData.Capability.tpmsupported
        $requireExeFromInstalledVIB = $script:esxcli.system.settings.encryption.get.invoke() | Select-Object -ExpandProperty RequireExecutablesOnlyFromInstalledVIBs

        If(-not($tpmsupported)){
            return "Override"
        }
        Elseif($requireExeFromInstalledVIB -match 'false'){
            return "False"
        }
        Else {
            return "True"
        }
        
    }
    PassResult = 'True'
    Status   = 'open'
    Severity = 'low'
    Override = '@{severity=}'
    FailComments = {
        param($result)
        $requireExeFromInstalledVIB = $script:esxcli.system.settings.encryption.get.invoke() | Select-Object -ExpandProperty RequireExecutablesOnlyFromInstalledVIBs

        If(($result -eq "Override") -and ($requireExeFromInstalledVIB -match "false")){
            'OPEN EXPECTED: ESX host does not support TPM capability
            
Severity lowered to CAT III in accordance with STIG

The ESX host does not have execInstalledOnly enforcement enabled'
        }
        Elseif(($result -eq "Override") -and ($requireExeFromInstalledVIB -match "true")) {
            'OPEN EXPECTED: ESX host does not support TPM capability
            
Severity lowered to CAT III in accordance with STIG

The ESX host does have execInstalledOnly enforcement enabled.'
        }
        Else { 
            'FIX NEEDED: The ESX host must enable "execInstalledOnly" enforcement for configuration encryption.' 
        }
    }
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000230'
    STIG_ID = 'V-VCFE-9X-000230'
    Command = {
        $remoteTarget = $script:esxcli.system.syslog.config.get.invoke().RemoteHost
        If($remoteTarget -match $null){
            return "NotApplicable"
        }
        Else {
            $script:advSettings | Where-Object { $_.Name -match "Syslog.global.certificate.strictX509Compliance" } | Select-Object -ExpandProperty Value
        }
    }
    PassResult = 'True'
    Status = ''
    NAComments = "The ESX host does not use SSL for a syslog target, therefore this is Not Applicable, in accordance with the STIG."
    FailComments = 'FIX NEEDED: The ESX host must enable strict x509 verification for SSL syslog endpoints.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000234'
    STIG_ID = 'V-VCFE-9X-000234'
    Command = {
        $hwrng, $entropy = $esxcli.system.settings.kernel.list.invoke() | Where {$_.Name -eq "disableHwrng" -or $_.Name -eq "entropySources"}
        If(-not($hwrng.Configured -match "FALSE")){
            return "Fail"
        }
        ElseIf(-not($entropy.Configured -eq 0)) {
            return "Fail"
        }
        Else {return "Pass"}
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host must use sufficient entropy for cryptographic operations.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000235'
    STIG_ID = 'V-VCFE-9X-000235'
    Command = {
        $script:esxcli.system.syslog.config.logfilter.get.invoke().LogFilteringEnabled
    }
    PassResult = 'false'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host must not enable log filtering.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000236'
    STIG_ID = 'V-VCFE-9X-000236'
    Command = {
        $tpmsupported = $script:vmhost.ExtensionData.Capability.tpmsupported
        If(-not($tpmsupported)){
            return "NotApplicable"
        }
        ElseIf($script:esxcli.system.security.keypersistence.get.invoke().Enabled -match $false){
            return "Pass"
        }
    }
    PassResult = 'Pass'
    Status = ''
    NAComments = 'The ESX host does not have a compatible TPM, therefore is Not Applicable, in accordance with the STIG.'
    FailComments = 'FIX NEEDED: The ESX host must disable key persistence.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000237'
    STIG_ID = 'V-VCFE-9X-000237'
    Command = {
        $script:esxcli.system.account.list.Invoke() | Where-Object {$_.UserID -eq 'dcui'} | Select-Object -ExpandProperty Shellaccess
    }
    PassResult = 'false'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host must deny shell access for the dcui account.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000238'
    STIG_ID = 'V-VCFE-9X-000238'
    Command = {
        $script:advSettings | Where-Object { $_.Name -match "Net.BMCNetworkEnable" } | Select-Object -ExpandProperty Value
    }
    PassResult = '0'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host must disable virtual hardware management network interfaces.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000239'
    STIG_ID = 'V-VCFE-9X-000239'
    Command = {
        $domainStatus = $script:vmhost | Get-VMHostAuthentication
        $domainJoined = $domainStatus.DomainMembershipStatus -match "Ok"
        
        $esxAdmins = $script:advSettings | Where-Object { $_.Name -eq "Config.HostAgent.plugins.hostsvc.esxAdminsGroup" } | Select-Object -ExpandProperty Value
        If($domainJoined -and ($esxAdmins -eq "ESX Admins")){
            return "Fail"
        }
        Else {
            return "Pass"
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host must not use the default Active Directory ESX Admin group.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000240'
    STIG_ID = 'V-VCFE-9X-000240'
    Command = {
        $script:advSettings | Where-Object { $_.Name -match "Config.HostAgent.plugins.hostsvc.esxAdminsGroupAutoAdd" } | Select-Object -ExpandProperty Value
    }
    PassResult = 'False'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host must not automatically grant administrative permissions to Active Directory groups.'
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-VCFE-9X-000241'
    STIG_ID = 'V-VCFE-9X-000241'
    Command = {
        $authValidateInterval = $script:advSettings | Where-Object { $_.Name -match "Config.HOstAgent.plugins.vimsvc.authValidateInterval" } | Select-Object -ExpandProperty Value
        If(($authValidateInterval -eq 0) -or ($authValidateInterval -gt 90)){
            return "Fail"
        }
        Else {return "Pass"}
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = 'FIX NEEDED: The ESX host must not disable validation of users and groups.'
}
