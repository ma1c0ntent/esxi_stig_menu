$rules += [PSCustomObject]@{
    VULN_ID = 'V-265977'
    STIG_ID = 'ESXI-80-000250'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must disable virtual hardware management network interfaces.'
    Command = { $advSettings | Where-Object { $_.Name -eq 'Net.BMCNetworkEnable' } | Select-Object -ExpandProperty Value }
    PassResult = 0
    Status = ''
    FailComments = "Expected value is 0. If the value is 1, the BMC network interface is enabled, which can pose a security risk. Disabling the BMC network interface can help mitigate potential vulnerabilities and reduce the attack surface of the ESXi host."
}
$rules += [PSCustomObject]@{
    VULN_ID = 'V-265976'
    STIG_ID = 'ESXI-80-000249'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must deny shell access for the dcui account.'
    Command = { 
        $esxcli.system.account.list.Invoke() | Where-Object {$_.UserID -eq 'dcui'} | Select-Object -ExpandProperty Shellaccess
    }
    PassResult = 'False'
    Status = ''
    FailComments = "The DCUI account should be disabled to prevent unauthorized access to the ESXi host. If the DCUI account is enabled, it can be a potential security risk as it allows direct access to the host's console. Disabling the DCUI account helps to enhance the security of the ESXi host by reducing the attack surface and preventing unauthorized access."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-265975'
    STIG_ID = 'ESXI-80-000248'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must disable key persistence.'
    Command = { 
        $esxcli.system.security.keypersistence.get.invoke() | Select-Object -ExpandProperty Enabled
    }
    PassResult = 'false'
    Status = ''
    FailComments = "The root account should be disabled to prevent unauthorized access to the ESXi host. If the root account is enabled, it can be a potential security risk as it allows direct access to the host's console with administrative privileges. Disabling the root account helps to enhance the security of the ESXi host by reducing the attack surface and preventing unauthorized access."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-265974'
    STIG_ID = 'ESXI-80-000247'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must use DOD-approved encryption to protect the confidentiality of network sessions.'
    Command = { 
        $arguments = $esxcli.system.tls.server.get.CreateArgs()
        $arguments.showprofiledefaults = $true
        $arguments.showcurrentbootprofile = $true
        $esxcli.system.tls.server.get.invoke($arguments) | Select-Object -ExpandProperty Profile 
    }
    PassResult = 'NIST_2024'
    Status = ''
    FailComments = "The ESXi host should be configured to use the NIST 2024 TLS profile for server connections to ensure that it is using secure and up-to-date cryptographic protocols and ciphers. If the ESXi host is not configured to use the NIST 2024 TLS profile for server connections, it may be using older and less secure protocols and ciphers, which can pose a security risk. Configuring the ESXi host to use the NIST 2024 TLS profile for server connections helps to enhance the security of the host by ensuring that it is using strong cryptographic protocols and ciphers for server communications."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258779'
    STIG_ID = 'ESXI-80-000224'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must verify certificates for SSL syslog endpoints.'
    Command = { $advSettings | Where-Object { $_.Name -eq 'Syslog.global.certificate.checkSSLCerts' } | Select-Object -ExpandProperty Value }
    PassResult = 'True'
    Status = ''
    FailComments = "The ESXi host should be configured to check SSL certificates for syslog connections to ensure that it is using secure and up-to-date cryptographic protocols and ciphers. If the ESXi host is not configured to check SSL certificates for syslog connections, it may be using older and less secure protocols and ciphers, which can pose a security risk. Configuring the ESXi host to check SSL certificates for syslog connections helps to enhance the security of the host by ensuring that it is using strong cryptographic protocols and ciphers for syslog communications."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258797'
    STIG_ID = 'ESXI-80-000243'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must configure a persistent log location for all locally stored logs.'
    Command = { $esxcli.system.syslog.config.get.Invoke() | Select-Object -ExpandProperty LocalLogOutputIsPersistent }
    PassResult = 'true'
    Status = ''
    FailComments = "The ESXi host should be configured to persist local syslog output to ensure that log data is retained across reboots and can be used for troubleshooting and forensic analysis. If the ESXi host is not configured to persist local syslog output, log data may be lost during reboots, which can hinder troubleshooting efforts and limit the ability to investigate security incidents. Configuring the ESXi host to persist local syslog output helps to enhance the security and manageability of the host by ensuring that log data is retained and available for analysis when needed."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258794'
    STIG_ID = 'ESXI-80-000239'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must configure the firewall to restrict access to services running on the host.'
    Command = {
        $services = $firewallExceptions | Where-Object {($_.Enabled -eq $true) -and ($_.ExtensionData.IpListUserConfigurable -eq $true)} | Select-Object Name,Enabled,@{N="AllIPEnabled";E={$_.ExtensionData.AllowedHosts.AllIP}},@{N="AllIPUserConfigurable";E={$_.ExtensionData.IpListUserConfigurable}}
        ForEach ($service in $services) {
            if ($service.AllIPEnabled -eq $true) {
                return 'False'
            }
        }
        return 'True'
    }
    PassResult = 'True'
    Status = ''
    FailComments = "The ESXi host should not have any firewall exceptions that allow traffic from all IP addresses, as this can pose a security risk by allowing unauthorized access to the host. If the ESXi host has firewall exceptions that allow traffic from all IP addresses, it can potentially expose the host to unauthorized access and increase the attack surface. Configuring the ESXi host to restrict firewall exceptions to specific IP addresses helps to enhance the security of the host by limiting access to trusted sources and reducing the risk of unauthorized access."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258787'
    STIG_ID = 'ESXI-80-000232'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must enable audit logging.'
    Command = { $advSettings | Where-Object { $_.Name -eq 'Syslog.global.auditRecord.storageEnable' } | Select-Object -ExpandProperty Value }
    PassResult = 'True'
    Status = ''
    FailComments = "The ESXi host should have the syslog audit record storage enabled to ensure that audit logs are persisted across reboots. If the syslog audit record storage is not enabled, audit logs may be lost during reboots, which can hinder troubleshooting efforts and limit the ability to investigate security incidents. Enabling the syslog audit record storage helps to enhance the security and manageability of the host by ensuring that audit data is retained and available for analysis when needed."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258784'
    STIG_ID = 'ESXI-80-000229'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must use DOD-approved certificates.'
    Command = { return $false }
    PassResult = 'True'
    FailComments = "OPEN EXPECTED: DoD Certificates aren't being done"
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258769'
    STIG_ID = 'ESXI-80-000214'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must configure the firewall to block network traffic by default.'
    Command = { 
        $firewall = $esxcli.network.firewall.get.invoke()
        If ($firewall.DefaultAction -ne 'DROP' -or $firewall.Enabled -ne $true) {
            return 'False'
        }
        else {
            return 'True'
        }
    }
    PassResult = 'True'
    FailComments = "The ESXi host should have the firewall enabled and set to drop by default to enhance the security of the host by blocking unauthorized access and reducing the attack surface. If the ESXi host does not have the firewall enabled or is not set to drop by default, it can potentially expose the host to unauthorized access and increase the risk of security incidents. Configuring the ESXi host to have the firewall enabled and set to drop by default helps to protect the host from unauthorized access and enhances its overall security posture."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258757'
    STIG_ID = 'ESXI-80-000196'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must set a timeout to automatically end idle DCUI sessions after 10 minutes.'
    Command = { 
        $dcuiTimeOut = $advSettings | Where-Object { $_.Name -eq 'UserVars.DcuiTimeOut' } | Select-Object -ExpandProperty Value
        If(($dcuiTimeOut -gt 600) -or ($dcuiTimeOut -eq 0)) {
            return 'Fail'
        }
        else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host should be configured to suppress shell warnings to prevent unauthorized users from being alerted to potential security risks when accessing the host's shell. If the ESXi host is not configured to suppress shell warnings, it can potentially alert unauthorized users to security risks and increase the likelihood of successful attacks. Configuring the ESXi host to suppress shell warnings helps to enhance the security of the host by preventing unauthorized users from being alerted to potential security risks and reducing the likelihood of successful attacks."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258756'
    STIG_ID = 'ESXI-80-000195'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must automatically stop shell services after 10 minutes.'
    Command = { 
        $esxShellTimeOut = $advSettings | Where-Object { $_.Name -eq 'UserVars.ESXiShellTimeOut' } | Select-Object -ExpandProperty Value
        If(($esxShellTimeOut -gt 600) -or ($esxShellTimeOut -eq 0)) {
            return 'Fail'
        }
        else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host should be configured to have a timeout for the ESXi Shell to prevent unauthorized users from maintaining access to the shell indefinitely. If the ESXi host does not have a timeout configured for the ESXi Shell, it can potentially allow unauthorized users to maintain access to the shell indefinitely, which can pose a security risk. Configuring the ESXi host to have a timeout for the ESXi Shell helps to enhance the security of the host by limiting the duration of shell access and reducing the risk of unauthorized access."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258746'
    STIG_ID = 'ESXI-80-000133'
    Severity = 'high'
    RuleTitle = 'The ESXi Image Profile and vSphere Installation Bundle (VIB) acceptance level must be verified.'
    Command = {
        $acceptanceLevel = $esxcli.software.acceptance.get.Invoke()
        If($acceptancelevel -in 'VMwareCertified','VMwareAccepted','PartnerSupported') {
            return 'Pass'
        }
        else {
            return 'Fail'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host should be configured to have an appropriate software acceptance level to ensure that only trusted and tested software is allowed to run on the host. If the ESXi host is not configured with an appropriate software acceptance level, it can potentially allow untrusted or untested software to run on the host, which can pose a security risk. Configuring the ESXi host with an appropriate software acceptance level helps to enhance the security of the host by ensuring that only trusted and tested software is allowed to run, reducing the risk of security incidents caused by untrusted or untested software."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258745'
    STIG_ID = 'ESXI-80-000132'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must synchronize internal information system clocks to an authoritative time source.'
    Command = { 
        $ntpserver = $ntpServers
        $ntpservice = $hostServices | Where-Object { $_.Label -eq "NTP Daemon" -or $_.Label -eq "PTP Daemon" }
        If(($ntpserver -ne $null) -and ("True -in $ntpservice.Running")) {
            return 'True'
        }
        else {
            return 'False'
        }
    }
    PassResult = 'True'
    Status = ''
    FailComments = "The ESXi host should be configured to use an NTP server and have the NTP service running to ensure that the host's time is accurate and synchronized with a reliable time source. If the ESXi host is not configured to use an NTP server or does not have the NTP service running, it can potentially lead to inaccurate timekeeping, which can cause issues with log timestamps, authentication, and other time-sensitive operations. Configuring the ESXi host to use an NTP server and have the NTP service running helps to enhance the security and reliability of the host by ensuring accurate timekeeping and synchronization with a trusted time source."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258744'
    STIG_ID = 'ESXI-80-000114'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must offload logs via syslog.'
    Command = { 
        $logHostValue = $advSettings | Where-Object { $_.Name -eq 'Syslog.global.logHost' } | Select-Object -ExpandProperty Value
        If($logHostValue -ne $null -and $logHostValue -ne '') {
            return 'Pass'
        }
        else {
            return 'Fail'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host should be configured to send syslog data to a remote log host to ensure that log data is centralized and can be used for monitoring, troubleshooting, and forensic analysis. If the ESXi host is not configured to send syslog data to a remote log host, log data may be stored locally on the host, which can be lost during reboots or may not be easily accessible for analysis. Configuring the ESXi host to send syslog data to a remote log host helps to enhance the security and manageability of the host by centralizing log data and ensuring that it is retained and available for analysis when needed."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258742'
    STIG_ID = 'ESXI-80-000111'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must enforce an unlock timeout of 15 minutes after a user account is locked out.'
    Command = { 
        $accountUnlockTime = $advSettings | Where-Object { $_.Name -eq 'Security.AccountUnlockTime' } | Select-Object -ExpandProperty Value
        If(($accountUnlockTime -lt 900) -or ($accountUnlockTime -eq 0)) {
            return 'Fail'
        }
        else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host should be configured to have an account unlock time of at least 900 seconds to prevent unauthorized users from quickly regaining access to the host after multiple failed login attempts. If the ESXi host has an account unlock time that is too short or set to 0, it can potentially allow unauthorized users to quickly regain access to the host after multiple failed login attempts, which can pose a security risk. Configuring the ESXi host to have an account unlock time of at least 900 seconds helps to enhance the security of the host by increasing the time it takes for unauthorized users to regain access after failed login attempts, reducing the likelihood of successful brute-force attacks."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258741'
    STIG_ID = 'ESXI-80-000094'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must enable Secure Boot.'
    Command = { 
       ($vmhost.ExtensionData.Capability).UefiSecureBoot
    }
    PassResult = 'True'
    Status = ''
    FailComments = "The ESXi host should be configured to use UEFI Secure Boot to ensure that the host's firmware and bootloader are protected against unauthorized modifications. If the ESXi host is not configured to use UEFI Secure Boot, it can potentially allow unauthorized modifications to the host's firmware and bootloader, which can pose a security risk. Configuring the ESXi host to use UEFI Secure Boot helps to enhance the security of the host by ensuring that only trusted firmware and bootloader components are allowed to run, reducing the risk of security incidents caused by unauthorized modifications."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258739'
    STIG_ID = 'ESXI-80-000068'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must set a timeout to automatically end idle shell sessions after fifteen minutes.'
    Command = { 
        $esxShellInteractiveTimeOut = $advSettings | Where-Object { $_.Name -eq 'UserVars.ESXiShellInteractiveTimeOut' } | Select-Object -ExpandProperty Value
        If(($esxShellInteractiveTimeOut -gt 900) -or ($esxShellInteractiveTimeOut -eq 0)) {
            return 'Fail'
        }
        else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host should be configured to have an interactive timeout for the ESXi Shell to prevent unauthorized users from maintaining interactive access to the shell indefinitely. If the ESXi host does not have an interactive timeout configured for the ESXi Shell, it can potentially allow unauthorized users to maintain interactive access to the shell indefinitely, which can pose a security risk. Configuring the ESXi host to have an interactive timeout for the ESXi Shell helps to enhance the security of the host by limiting the duration of interactive shell access and reducing the risk of unauthorized access."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258738'
    STIG_ID = 'ESXI-80-000052'
    Severity = 'medium'
    RuleTitle = 'The ESXi host Secure Shell (SSH) daemon must ignore .rhosts files.'
    Command = { 
        $esxcli.system.ssh.server.config.list.invoke() | Where-Object {$_.Key -eq 'ignorerhosts'} | Select-Object -ExpandProperty Value
    }
    PassResult = 'yes'
    Status = ''
    FailComments = "The ESXi host should be configured to ignore rhosts files for SSH to prevent unauthorized access through the use of rhosts files. If the ESXi host is not configured to ignore rhosts files for SSH, it can potentially allow unauthorized users to gain access to the host using rhosts files, which can pose a security risk. Configuring the ESXi host to ignore rhosts files for SSH helps to enhance the security of the host by preventing unauthorized access through the use of rhosts files and reducing the risk of security incidents caused by unauthorized SSH access."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258737'
    STIG_ID = 'ESXI-80-000049'
    Severity = 'low'
    RuleTitle = 'The ESXi host must uniquely identify and must authenticate organizational users by using Active Directory.'
    Command = { 
        $domainStatus = $hostAuthentication
        $domainJoined = $domainStatus.DomainMembershipStatus -in @('Ok', 'ClientTrustBroken', 'FullyJoined')
        
        # Define expected system accounts
        $expectedAccounts = @('root', 'dcui', 'vpxuser')

        # Check for unexpected accounts
        $unexpectedAccounts = $accounts | Where-Object { $_ -notin $expectedAccounts }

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
    FailComments = "The ESXi host should be configured to use Active Directory for authentication and should not have any unexpected accounts to ensure that only authorized users can access the host. If the ESXi host is not configured to use Active Directory for authentication or has unexpected accounts, it can potentially allow unauthorized users to gain access to the host, which can pose a security risk. Configuring the ESXi host to use Active Directory for authentication and ensuring that there are no unexpected accounts helps to enhance the security of the host by restricting access to authorized users and reducing the risk of security incidents caused by unauthorized access."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258735'
    STIG_ID = 'ESXI-80-000043'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must prohibit password reuse for a minimum of five generations.'
    Command = { 
        $passwordHistory = $advSettings | Where-Object { $_.Name -eq 'Security.PasswordHistory' } | Select-Object -ExpandProperty Value
        if($passwordHistory -gt 5) {
            return 'Fail'
        }
        else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host should be configured to have a password history of 5 or less to prevent users from reusing old passwords and enhance the security of the host. If the ESXi host has a password history that is too long, it can potentially allow users to reuse old passwords, which can pose a security risk. Configuring the ESXi host to have a password history of 5 or less helps to enhance the security of the host by preventing users from reusing old passwords and reducing the risk of security incidents caused by weak or reused passwords."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258734'
    STIG_ID = 'ESXI-80-000035'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must enforce password complexity by configuring a password quality policy.'
    Command = { 
        $advSettings | Where-Object { $_.Name -eq 'Security.PasswordQualityControl' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'similar=deny retry=3 min=disabled,disabled,disabled,disabled,15'
    Status = ''
    FailComments = "The ESXi host should be configured with appropriate password quality control settings to ensure that users create strong and secure passwords. If the ESXi host is not configured with appropriate password quality control settings, it can potentially allow users to create weak or easily guessable passwords, which can pose a security risk. Configuring the ESXi host with appropriate password quality control settings helps to enhance the security of the host by enforcing strong password requirements and reducing the risk of security incidents caused by weak passwords."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258800'
    STIG_ID = 'ESXI-80-000246'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must not enable log filtering.'
    Command = { 
        $esxcli.system.syslog.config.logfilter.get.invoke() | Select-Object -ExpandProperty LogFilteringEnabled
    }
    PassResult = 'false'
    Status = ''
    FailComments = "The ESXi host should be configured to have syslog log filtering disabled to ensure that all log messages are captured and available for analysis. If the ESXi host has syslog log filtering enabled, it can potentially filter out important log messages, which can hinder troubleshooting efforts and limit the ability to investigate security incidents. Configuring the ESXi host to have syslog log filtering disabled helps to enhance the security and manageability of the host by ensuring that all log messages are captured and available for analysis when needed."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258799'
    STIG_ID = 'ESXI-80-000245'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must use sufficient entropy for cryptographic operations.'
    Command = { 
        $kernelSettings = $esxcli.system.settings.kernel.list.invoke()
        $disableHwrng    = $kernelSettings | Where-Object { $_.Name -eq "disableHwrng" }  | Select-Object -ExpandProperty Configured
        $entropySources  = $kernelSettings | Where-Object { $_.Name -eq "entropySources" } | Select-Object -ExpandProperty Configured
        if($disableHwrng -ne $false -or $entropySources -ne 0) {
            return 'Fail'
        }
        else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host should be configured to have hardware random number generator (HWRNG) support enabled and properly configured to ensure that the host has access to high-quality random numbers for cryptographic operations. If the ESXi host has HWRNG support disabled or not properly configured, it can potentially lead to weak cryptographic operations, which can pose a security risk. Configuring the ESXi host to have HWRNG support enabled and properly configured helps to enhance the security of the host by ensuring access to high-quality random numbers for cryptographic operations, reducing the risk of security incidents caused by weak cryptography."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258798'
    STIG_ID = 'ESXI-80-000244'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must enforce the exclusive running of executables from approved VIBs.'
    Command = { 
        $advSettings | Where-Object { $_.Name -eq 'VMkernel.Boot.execInstalledOnly' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'True'
    Status = ''
    FailComments = "The ESXi host should be configured to only execute installed modules during boot to enhance the security of the host by preventing the execution of unauthorized or potentially malicious modules. If the ESXi host is not configured to only execute installed modules during boot, it can potentially allow unauthorized or malicious modules to be executed, which can pose a security risk. Configuring the ESXi host to only execute installed modules during boot helps to reduce the attack surface and enhance the overall security posture of the host."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258796'
    STIG_ID = 'ESXI-80-000241'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must not use the default Active Directory ESX Admin group.'
    Command = { 
         $esxAdminsGroup =$advSettings | Where-Object { $_.Name -eq 'Config.HostAgent.plugins.hostsvc.esxAdminsGroup' } | Select-Object -ExpandProperty Value
         If($esxAdminsGroup -eq "ESX Admins") {
            return 'Fail'
         }
         else {
            return 'Pass'
         }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host should be configured to use a custom administrators group instead of the default 'ESX Admins' group to enhance the security of the host by allowing for more granular control over administrative access. If the ESXi host is configured to use the default 'ESX Admins' group, it can potentially allow unauthorized users who are members of that group to gain administrative access to the host, which can pose a security risk. Configuring the ESXi host to use a custom administrators group helps to reduce the attack surface and enhance the overall security posture of the host by allowing for more granular control over administrative access."
}



# ============================================================
# VMware vSphere 8.0 ESXi STIG V2R3 - Remaining Rules
# Auto-generated to match existing STIGs.ps1 style
# Covers all rules not yet implemented in STIGs.ps1
# ============================================================

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258728'
    STIG_ID = 'ESXI-80-000005'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must enforce the limit of three consecutive invalid logon attempts by a user.'
    Command = {
        $advSettings | Where-Object { $_.Name -eq 'Security.AccountLockFailures' } | Select-Object -ExpandProperty Value
    }
    PassResult = '3'
    Status = ''
    FailComments = "The ESXi host must enforce the limit of three consecutive invalid logon attempts by a user. The Security.AccountLockFailures setting must be set to 3. If set to a different value, the host may allow excessive failed logon attempts, increasing the risk of brute-force attacks against user accounts."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258729'
    STIG_ID = 'ESXI-80-000006'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must display the Standard Mandatory DOD Notice and Consent Banner before granting access to the system via the Direct Console User Interface (DCUI).'
    Command = {
        return $false
    }
    PassResult = 'True'
    Status = ''
    FailComments = "OPEN EXPECTED: DCSA Banner is used in lieu of the standard DoD Notice and Consent Banner per site policy."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258730'
    STIG_ID = 'ESXI-80-000008'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must enable lockdown mode.'
    Command = {
        $lockdownMode = $vmhost.ExtensionData.Config.LockdownMode
        if ($lockdownMode -in @('lockdownNormal', 'lockdownStrict')) {
            return 'Pass'
        }
        else {
            return 'Fail'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host must enable lockdown mode to ensure that all management actions are performed through vCenter Server. If lockdown mode is disabled, direct access to the host is possible without vCenter, which increases the attack surface. Lockdown mode should be set to either Normal or Strict."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258731'
    STIG_ID = 'ESXI-80-000010'
    Severity = 'medium'
    RuleTitle = 'The ESXi host client must be configured with an idle session timeout.'
    Command = {
        $sessionTimeout = $advSettings | Where-Object { $_.Name -eq 'UserVars.HostClientSessionTimeout' } | Select-Object -ExpandProperty Value
        if (($sessionTimeout -gt 900) -or ($sessionTimeout -eq 0)) {
            return 'Fail'
        }
        else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host client must be configured with an idle session timeout of 900 seconds or less. If the UserVars.HostClientSessionTimeout setting is greater than 900 or set to 0 (no timeout), idle sessions may remain open indefinitely, increasing the risk of unauthorized access to the host client."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258732'
    STIG_ID = 'ESXI-80-000014'
    Severity = 'high'
    RuleTitle = 'The ESXi host Secure Shell (SSH) daemon must use FIPS 140-2 validated cryptographic modules to protect the confidentiality of remote access sessions.'
    Command = {
        $esxcli.system.security.fips140.ssh.get.invoke() | Select-Object -ExpandProperty Enabled
    }
    PassResult = 'true'
    Status = ''
    FailComments = "The ESXi host SSH daemon must use FIPS 140-2 validated cryptographic modules to protect the confidentiality of remote access sessions. If FIPS mode is not enabled for SSH, the host may use non-FIPS cryptographic modules that do not meet federal requirements for protecting sensitive data in transit."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258733'
    STIG_ID = 'ESXI-80-000015'
    Severity = 'medium'
    RuleTitle = 'The ESXi must produce audit records containing information to establish what type of events occurred.'
    Command = {
        $advSettings | Where-Object { $_.Name -eq 'Config.HostAgent.log.level' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'info'
    Status = ''
    FailComments = "The ESXi host must produce audit records containing information to establish what type of events occurred. The Config.HostAgent.log.level setting must be set to 'info'. If set to a less verbose level such as 'warning' or 'error', insufficient audit data will be captured to investigate security incidents."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258736'
    STIG_ID = 'ESXI-80-000047'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must be configured to disable nonessential capabilities by disabling the Managed Object Browser (MOB).'
    Command = {
        $advSettings | Where-Object { $_.Name -eq 'Config.HostAgent.plugins.solo.enableMob' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'False'
    Status = ''
    FailComments = "The ESXi host must disable the Managed Object Browser (MOB) as it is a nonessential capability that can expose internal objects and operations of the host. If Config.HostAgent.plugins.solo.enableMob is set to 'true', the MOB is accessible, which can be leveraged by attackers to enumerate host configuration details and modify settings."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258740'
    STIG_ID = 'ESXI-80-000085'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must implement Secure Boot enforcement.'
    Command = {
        $esxcli.system.settings.encryption.get.invoke() | Select-Object -ExpandProperty RequireSecureBoot
    }
    PassResult = 'true'
    Status = ''
    FailComments = "The ESXi host must implement Secure Boot enforcement so that only cryptographically verified bootloader and kernel components are allowed to execute. If RequireSecureBoot is not enabled, an attacker with physical or firmware access could tamper with boot components. Note: If the host does not have a compatible TPM, this finding is downgraded to CAT III."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258743'
    STIG_ID = 'ESXI-80-000113'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must allocate audit record storage capacity to store at least one week''s worth of audit records.'
    Command = {
        $advSettings | Where-Object { $_.Name -eq 'Syslog.global.auditRecord.storageCapacity' } | Select-Object -ExpandProperty Value
    }
    PassResult = 100
    Status = ''
    FailComments = "The ESXi host must allocate sufficient audit record storage capacity to retain at least one week's worth of audit records. The Syslog.global.auditRecord.storageCapacity setting must be set to 100 (MB). If audit storage capacity is insufficient, older records may be overwritten before they can be reviewed or exported."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258747'
    STIG_ID = 'ESXI-80-000145'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must enable bidirectional Challenge-Handshake Authentication Protocol (CHAP) authentication for Internet Small Computer Systems Interface (iSCSI) traffic.'
    Command = {
        $iscsiAdapters = $hostHbas | Where-Object { $_.Type -eq 'iscsi' }
        if ($iscsiAdapters -eq $null -or $iscsiAdapters.Count -eq 0) {
            return 'NotApplicable'
        }
        $authProps = $iscsiAdapters | Select-Object -ExpandProperty AuthenticationProperties
        foreach ($prop in $authProps) {
            if ($prop.ChapType -ne 'Required' -or $prop.MutualChapEnabled -ne $true) {
                return 'Fail'
            }
        }
        return 'Pass'
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host must enable bidirectional CHAP authentication for iSCSI traffic to ensure mutual authentication between the host and iSCSI targets. If CHAP is not set to Required for both directions, unauthorized systems may be able to access iSCSI storage, potentially compromising data confidentiality and integrity. If iSCSI is not in use, this check is not applicable."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258748'
    STIG_ID = 'ESXI-80-000160'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must protect the confidentiality and integrity of transmitted information by isolating vMotion traffic.'
    Command = {
        $vmkAdapters = $vmkAdapters | Where-Object { $_.VMotionEnabled -eq $true }
        if ($vmkAdapters -eq $null -or $vmkAdapters.Count -eq 0) {
            return 'NotApplicable'
        }
        foreach ($vmk in $vmkAdapters) {
            if ($vmk.ManagementTrafficEnabled -eq $true -or
                $vmk.FaultToleranceLoggingEnabled -eq $true -or
                $vmk.VsanTrafficEnabled -eq $true) {
                return 'Fail'
            }
        }
        return 'Pass'
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host must isolate vMotion traffic to a dedicated VMkernel adapter and VLAN to protect the confidentiality and integrity of VM memory contents in transit. If vMotion is co-mingled with other traffic types or is routable to systems other than trusted ESXi hosts, live migration data could be intercepted or tampered with."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258750'
    STIG_ID = 'ESXI-80-000187'
    Severity = 'medium'
    RuleTitle = 'The ESXi host Secure Shell (SSH) daemon must be configured to only use FIPS 140-2 validated ciphers.'
    Command = {
        $esxcli.system.ssh.server.config.list.invoke() | Where-Object { $_.Key -eq 'ciphers' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr'
    Status = ''
    FailComments = "The ESXi host SSH daemon must be configured to only use FIPS 140-2 validated ciphers. The accepted ciphers are: aes256-gcm@openssh.com, aes128-gcm@openssh.com, aes256-ctr, aes192-ctr, aes128-ctr. If any non-FIPS ciphers are configured, SSH sessions may use cryptographic algorithms that do not meet federal security requirements."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258751'
    STIG_ID = 'ESXI-80-000189'
    Severity = 'medium'
    RuleTitle = 'The ESXi host DCUI.Access list must be verified.'
    Command = {
        $advSettings | Where-Object { $_.Name -eq 'DCUI.Access' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'root'
    Status = ''
    FailComments = "The ESXi host DCUI.Access list must be restricted to only the root user. If additional local user accounts are listed in DCUI.Access, those accounts can bypass lockdown mode restrictions and access the DCUI directly, which can circumvent intended access controls and audit logging."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258752'
    STIG_ID = 'ESXI-80-000191'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must display the Standard Mandatory DOD Notice and Consent Banner before granting access to the system via Secure Shell (SSH).'
    Command = {
        return $false
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "OPEN EXPECTED: DCSA Banner is used in lieu of the standard DoD Notice and Consent Banner per site policy."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258753'
    STIG_ID = 'ESXI-80-000192'
    Severity = 'medium'
    RuleTitle = 'The ESXi host Secure Shell (SSH) daemon must display the Standard Mandatory DOD Notice and Consent Banner before granting access to the system.'
    Command = {
        $esxcli.system.ssh.server.config.list.invoke() | Where-Object { $_.Key -eq 'banner' } | Select-Object -ExpandProperty Value
    }
    PassResult = '/etc/issue'
    Status = ''
    FailComments = "The ESXi host SSH daemon must be configured to display the Standard Mandatory DOD Notice and Consent Banner by setting the 'banner' SSH config option to '/etc/issue'. If the SSH banner is not set to /etc/issue, connecting users will not be presented with the required DOD consent notice before authentication."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258754'
    STIG_ID = 'ESXI-80-000193'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must be configured to disable nonessential capabilities by disabling Secure Shell (SSH).'
    Command = {
        $sshService = $hostServices | Where-Object { $_.Label -eq 'SSH' }
        if ($sshService.Running -eq $true) {
            return 'Fail'
        }
        else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host must have the SSH service disabled as it is a nonessential capability that increases the attack surface of the host. If the SSH service is running, it provides an additional network-accessible entry point that could be exploited. SSH should only be enabled temporarily for maintenance and disabled afterward."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258755'
    STIG_ID = 'ESXI-80-000194'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must be configured to disable nonessential capabilities by disabling the ESXi shell.'
    Command = {
        $shellService = $hostServices | Where-Object { $_.Label -eq 'ESXi Shell' }
        if ($shellService.Running -eq $true) {
            return 'Fail'
        }
        else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host must have the ESXi Shell service disabled as it is a nonessential capability that increases the attack surface of the host. If the ESXi Shell service is running, it allows direct shell access to the host operating system. The shell should only be enabled temporarily for troubleshooting and disabled immediately afterward."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258758'
    STIG_ID = 'ESXI-80-000198'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must protect the confidentiality and integrity of transmitted information by isolating ESXi management traffic.'
    Command = {
        $mgmtVmk = $vmkAdapters | Where-Object { $_.ManagementTrafficEnabled -eq $true }
        if ($mgmtVmk -eq $null -or $mgmtVmk.Count -eq 0) {
            return 'Fail'
        }
        foreach ($vmk in $mgmtVmk) {
            if ($vmk.VMotionEnabled -eq $true -or
                $vmk.FaultToleranceLoggingEnabled -eq $true -or
                $vmk.VsanTrafficEnabled -eq $true) {
                return 'Fail'
            }
        }
        return 'Pass'
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host must isolate ESXi management traffic to a dedicated VMkernel adapter and network segment. If management traffic is co-mingled with other traffic types such as vMotion, VM, or storage traffic on the same VMkernel, sensitive management communications could be exposed or disrupted by non-management systems."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258759'
    STIG_ID = 'ESXI-80-000199'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must protect the confidentiality and integrity of transmitted information by isolating IP-based storage traffic.'
    Command = {
        # Check all VMkernels that are not management, vMotion, or FT logging for mixed services
        $storageVmks = $vmkAdapters | Where-Object {
            $_.ManagementTrafficEnabled -eq $false -and
            $_.VMotionEnabled -eq $false -and
            $_.FaultToleranceLoggingEnabled -eq $false
        }
        if ($storageVmks -eq $null -or $storageVmks.Count -eq 0) {
            return 'NotApplicable'
        }
        foreach ($vmk in $storageVmks) {
            if ($vmk.ManagementTrafficEnabled -eq $true -or
                $vmk.VMotionEnabled -eq $true -or
                $vmk.FaultToleranceLoggingEnabled -eq $true) {
                return 'Fail'
            }
        }
        return 'Pass'
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host must isolate IP-based storage traffic (NFS, iSCSI, vSAN) to dedicated VMkernel adapters and VLANs separate from other traffic types. If storage traffic shares a network segment with management or VM traffic, storage communications could be intercepted or disrupted. If IP-based storage is not in use, this check is not applicable."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258760'
    STIG_ID = 'ESXI-80-000201'
    Severity = 'medium'
    RuleTitle = 'The ESXi host lockdown mode exception users list must be verified.'
    Command = {
        $vmhostView = $vmhost | Get-View
        $lockdown = Get-View $vmhostView.ConfigManager.HostAccessManager
        $exceptions = $lockdown.QueryLockdownExceptions()
        if ($exceptions -eq $null -or $exceptions.Count -eq 0) {
            return 'Pass'
        }
        else {
            return 'Fail'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host lockdown mode exception users list must be verified and should be empty unless specific accounts require direct host access for operational reasons. Any accounts listed in the exception list bypass lockdown mode restrictions. If undocumented or unauthorized accounts exist in the exception list, this is a finding."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258761'
    STIG_ID = 'ESXI-80-000202'
    Severity = 'medium'
    RuleTitle = 'The ESXi host Secure Shell (SSH) daemon must not allow host-based authentication.'
    Command = {
        $esxcli.system.ssh.server.config.list.invoke() | Where-Object { $_.Key -eq 'hostbasedauthentication' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'no'
    Status = ''
    FailComments = "The ESXi host SSH daemon must not allow host-based authentication. Host-based authentication relies on the client's hostname and user identity rather than cryptographic credentials, which is less secure and can be spoofed. The hostbasedauthentication SSH option must be set to 'no' to prevent this authentication method."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258762'
    STIG_ID = 'ESXI-80-000204'
    Severity = 'medium'
    RuleTitle = 'The ESXi host Secure Shell (SSH) daemon must not permit user environment settings.'
    Command = {
        $esxcli.system.ssh.server.config.list.invoke() | Where-Object { $_.Key -eq 'permituserenvironment' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'no'
    Status = ''
    FailComments = "The ESXi host SSH daemon must not permit user environment settings. Allowing users to set environment variables through SSH can enable privilege escalation and bypassing of security controls. The permituserenvironment SSH option must be set to 'no' to prevent users from manipulating environment settings during SSH sessions."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258763'
    STIG_ID = 'ESXI-80-000207'
    Severity = 'low'
    RuleTitle = 'The ESXi host Secure Shell (SSH) daemon must be configured to not allow gateway ports.'
    Command = {
        $esxcli.system.ssh.server.config.list.invoke() | Where-Object { $_.Key -eq 'gatewayports' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'no'
    Status = ''
    FailComments = "The ESXi host SSH daemon must be configured to not allow gateway ports. Gateway ports allow remote hosts to connect to ports forwarded on behalf of a client, which can be used to bypass firewall controls and create unauthorized network paths. The gatewayports SSH option must be set to 'no'."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258764'
    STIG_ID = 'ESXI-80-000209'
    Severity = 'medium'
    RuleTitle = 'The ESXi host Secure Shell (SSH) daemon must not permit tunnels.'
    Command = {
        $esxcli.system.ssh.server.config.list.invoke() | Where-Object { $_.Key -eq 'permittunnel' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'no'
    Status = ''
    FailComments = "The ESXi host SSH daemon must not permit tunnels. SSH tunneling can be used to bypass network security controls and create covert communication channels through the host. The permittunnel SSH option must be set to 'no' to prevent unauthorized use of the SSH connection as a tunnel for other protocols."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258765'
    STIG_ID = 'ESXI-80-000210'
    Severity = 'low'
    RuleTitle = 'The ESXi host Secure Shell (SSH) daemon must set a timeout count on idle sessions.'
    Command = {
        $esxcli.system.ssh.server.config.list.invoke() | Where-Object { $_.Key -eq 'clientalivecountmax' } | Select-Object -ExpandProperty Value
    }
    PassResult = '3'
    Status = ''
    FailComments = "The ESXi host SSH daemon must set a timeout count on idle sessions. The clientalivecountmax setting controls how many keepalive messages are sent without a response before the session is terminated. It must be set to '3' to ensure that idle sessions are properly terminated after the keepalive interval expires, reducing the risk of abandoned sessions being hijacked."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258766'
    STIG_ID = 'ESXI-80-000211'
    Severity = 'low'
    RuleTitle = 'The ESXi host Secure Shell (SSH) daemon must set a timeout interval on idle sessions.'
    Command = {
        $esxcli.system.ssh.server.config.list.invoke() | Where-Object { $_.Key -eq 'clientaliveinterval' } | Select-Object -ExpandProperty Value
    }
    PassResult = '200'
    Status = ''
    FailComments = "The ESXi host SSH daemon must set a timeout interval on idle sessions. The clientaliveinterval setting specifies the interval in seconds after which the server sends a keepalive message if no data has been received. It must be set to '200' seconds to ensure that idle sessions are detected and eventually terminated when combined with the clientalivecountmax setting."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258767'
    STIG_ID = 'ESXI-80-000212'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must disable Simple Network Management Protocol (SNMP) v1 and v2c.'
    Command = {
        $snmpConfig = $snmpConfig
        if ($snmpConfig.Enabled -eq $true) {
            return 'Fail'
        }
        else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host must disable SNMP v1 and v2c as these versions transmit community strings in cleartext and lack strong authentication. If SNMP is enabled and not exclusively using v3 with authentication and privacy, sensitive host information could be enumerated or SNMP traps could be spoofed. Disable SNMP entirely if not needed, or configure exclusively for SNMPv3."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258768'
    STIG_ID = 'ESXI-80-000213'
    Severity = 'low'
    RuleTitle = 'The ESXi host must disable Inter-Virtual Machine (VM) Transparent Page Sharing.'
    Command = {
        $advSettings | Where-Object { $_.Name -eq 'Mem.ShareForceSalting' } | Select-Object -ExpandProperty Value
    }
    PassResult = 2
    Status = ''
    FailComments = "The ESXi host must disable Inter-VM Transparent Page Sharing by setting Mem.ShareForceSalting to 2. Transparent Page Sharing (TPS) can be exploited as a side-channel to infer information about memory contents in other VMs. Setting this value to 2 ensures memory pages are only shared within the same VM, preventing cross-VM information leakage."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258770'
    STIG_ID = 'ESXI-80-000215'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must enable Bridge Protocol Data Units (BPDU) filter on the host to prevent being locked out of physical switch ports with Portfast and BPDU Guard enabled.'
    Command = {
        $advSettings | Where-Object { $_.Name -eq 'Net.BlockGuestBPDU' } | Select-Object -ExpandProperty Value
    }
    PassResult = 1
    Status = ''
    FailComments = "The ESXi host must enable BPDU filter by setting Net.BlockGuestBPDU to 1 to prevent VMs from sending BPDU frames that could interact with physical switch Spanning Tree Protocol. If guest VMs are able to send BPDU frames, they could trigger BPDU Guard on physical switch ports causing those ports to enter an error-disabled state, disrupting network connectivity."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258771'
    STIG_ID = 'ESXI-80-000216'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must configure virtual switch security policies to reject forged transmits.'
    Command = {
        $vSwitchPolicy = $vSwitches | Get-SecurityPolicy | Where-Object { $_.ForgedTransmits -eq $true }
        $pgPolicy = $portGroups | Get-SecurityPolicy | Where-Object { $_.ForgedTransmits -eq $true }
        if ($vSwitchPolicy -or $pgPolicy) {
            return 'Fail'
        }
        else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host must configure virtual switch security policies to reject forged transmits. If forged transmit is set to Accept, a VM with a spoofed MAC address can send traffic impersonating another system on the network, enabling man-in-the-middle attacks or bypassing network access controls. Note: This applies to standard switches; distributed switches are covered by the vCenter STIG."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258772'
    STIG_ID = 'ESXI-80-000217'
    Severity = 'high'
    RuleTitle = 'The ESXi host must configure virtual switch security policies to reject Media Access Control (MAC) address changes.'
    Command = {
        $vSwitchPolicy = $vSwitches | Get-SecurityPolicy | Where-Object { $_.MacChanges -eq $true }
        $pgPolicy = $portGroups | Get-SecurityPolicy | Where-Object { $_.MacChanges -eq $true }
        if ($vSwitchPolicy -or $pgPolicy) {
            return 'Fail'
        }
        else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host must configure virtual switch security policies to reject MAC address changes. If MAC address changes are allowed, a VM's guest OS can change its effective MAC address, potentially allowing it to impersonate other VMs or systems on the network and intercept traffic intended for those systems. Note: This applies to standard switches; distributed switches are covered by the vCenter STIG."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258773'
    STIG_ID = 'ESXI-80-000218'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must configure virtual switch security policies to reject promiscuous mode requests.'
    Command = {
        $vSwitchPolicy = $vSwitches | Get-SecurityPolicy | Where-Object { $_.AllowPromiscuous -eq $true }
        $pgPolicy = $portGroups | Get-SecurityPolicy | Where-Object { $_.AllowPromiscuous -eq $true }
        if ($vSwitchPolicy -or $pgPolicy) {
            return 'Fail'
        }
        else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host must configure virtual switch security policies to reject promiscuous mode requests. If promiscuous mode is allowed, a VM can listen to all traffic on the virtual switch segment, enabling passive eavesdropping on other VM communications. Note: This applies to standard switches; distributed switches are covered by the vCenter STIG."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258774'
    STIG_ID = 'ESXI-80-000219'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must restrict use of the dvFilter network application programming interface (API).'
    Command = {
        $dvFilterIP = $advSettings | Where-Object { $_.Name -eq 'Net.DVFilterBindIpAddress' } | Select-Object -ExpandProperty Value
        if ($dvFilterIP -eq $null -or $dvFilterIP -eq '') {
            return 'Pass'
        }
        else {
            return 'Fail'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host must restrict use of the dvFilter network API by ensuring Net.DVFilterBindIpAddress is blank unless a security appliance is in use. If a non-empty IP address is configured without a legitimate security appliance, the dvFilter API may be exposed to unauthorized network-based manipulation of VM traffic. This setting should only be populated if an approved security appliance is actively in use."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258775'
    STIG_ID = 'ESXI-80-000220'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must restrict the use of Virtual Guest Tagging (VGT) on standard switches.'
    Command = {
        $vgtGroups = $portGroups | Where-Object { $_.VLanId -eq 4095 }
        if ($vgtGroups -and $vgtGroups.Count -gt 0) {
            return 'Fail'
        }
        else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host must restrict the use of Virtual Guest Tagging (VGT) on standard switches. Setting a port group VLAN ID to 4095 enables VGT, allowing guest VMs to tag their own traffic with any VLAN ID, potentially allowing them to access VLANs they are not authorized to reach. Note: This applies to standard switches; distributed switches are covered by the vCenter STIG."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258776'
    STIG_ID = 'ESXI-80-000221'
    Severity = 'high'
    RuleTitle = 'The ESXi host must have all security patches and updates installed.'
    Command = { $vmhost.Build }
    PassResult = $script:ESXi80_latestBuild
    Status = ''
    FailComments = "The ESXi host must be running the latest released build of ESXi 8.0 to ensure all security patches and mitigations are applied. If the host is running an older build, it may be vulnerable to known security issues that have been addressed in subsequent updates. Regularly updating to the latest build is critical for maintaining the security posture of the host."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258777'
    STIG_ID = 'ESXI-80-000222'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must not suppress warnings that the local or remote shell sessions are enabled.'
    Command = {
        $advSettings | Where-Object { $_.Name -eq 'UserVars.SuppressShellWarning' } | Select-Object -ExpandProperty Value
    }
    PassResult = 0
    Status = ''
    FailComments = "The ESXi host must not suppress warnings that the local or remote shell sessions are enabled. The UserVars.SuppressShellWarning setting must be set to 0. If shell warnings are suppressed, administrators may not be alerted when SSH or ESXi Shell are enabled, allowing those services to remain active unnoticed and increasing the security risk."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258778'
    STIG_ID = 'ESXI-80-000223'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must not suppress warnings about unmitigated hyperthreading vulnerabilities.'
    Command = {
        $advSettings | Where-Object { $_.Name -eq 'UserVars.SuppressHyperthreadWarning' } | Select-Object -ExpandProperty Value
    }
    PassResult = 0
    Status = ''
    FailComments = "The ESXi host must not suppress warnings about unmitigated hyperthreading vulnerabilities. The UserVars.SuppressHyperthreadWarning setting must be set to 0. Suppressing these warnings prevents administrators from being informed about potential side-channel vulnerabilities related to hyperthreading, such as L1TF/MDS, which may require remediation actions."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258780'
    STIG_ID = 'ESXI-80-000225'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must enable volatile key destruction.'
    Command = {
        $advSettings | Where-Object { $_.Name -eq 'Mem.MemEagerZero' } | Select-Object -ExpandProperty Value
    }
    PassResult = 1
    Status = ''
    FailComments = "The ESXi host must enable volatile key destruction by setting Mem.MemEagerZero to 1. This ensures that memory pages are zeroed out when released, preventing sensitive data such as cryptographic keys from remaining in memory and being potentially accessible to subsequent processes or VMs that are allocated those same memory pages."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258781'
    STIG_ID = 'ESXI-80-000226'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must configure a session timeout for the vSphere API.'
    Command = {
        $sessionTimeout = $advSettings | Where-Object { $_.Name -eq 'Config.HostAgent.vmacore.soap.sessionTimeout' } | Select-Object -ExpandProperty Value
        if ($sessionTimeout -ne 30) {
            return 'Fail'
        }
        else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host must configure a session timeout of 30 minutes for the vSphere API by setting Config.HostAgent.vmacore.soap.sessionTimeout to 30. If the API session timeout is not set or is set too high, idle API sessions could remain active and be exploited by an attacker to perform unauthorized operations on the host."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258782'
    STIG_ID = 'ESXI-80-000227'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must be configured with an appropriate maximum password age.'
    Command = {
        $advSettings | Where-Object { $_.Name -eq 'Security.PasswordMaxDays' } | Select-Object -ExpandProperty Value
    }
    PassResult = 90
    Status = ''
    FailComments = "The ESXi host must be configured with a maximum password age of 90 days by setting Security.PasswordMaxDays to 90. If the maximum password age is not configured or is set too high, passwords may remain in use indefinitely, increasing the risk of compromised credentials being used for extended periods without forced rotation."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258783'
    STIG_ID = 'ESXI-80-000228'
    Severity = 'medium'
    RuleTitle = 'The ESXi Common Information Model (CIM) service must be disabled.'
    Command = {
        $cimService = $hostServices | Where-Object { $_.Label -eq 'CIM Server' }
        if ($cimService.Running -eq $true -or $cimService.Policy -ne 'off') {
            return 'Fail'
        }
        else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host must have the Common Information Model (CIM) service disabled as it is a nonessential capability that exposes hardware management interfaces over the network. If the CIM Server service is running, it provides an additional attack surface that could be leveraged to gain information about or control over the host hardware. The service should be stopped and its startup policy set to manual."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258785'
    STIG_ID = 'ESXI-80-000230'
    Severity = 'medium'
    RuleTitle = 'The ESXi host Secure Shell (SSH) daemon must disable port forwarding.'
    Command = {
        $esxcli.system.ssh.server.config.list.invoke() | Where-Object { $_.Key -eq 'allowtcpforwarding' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'no'
    Status = ''
    FailComments = "The ESXi host SSH daemon must disable port forwarding by setting allowtcpforwarding to 'no'. SSH port forwarding allows tunneling of arbitrary TCP connections through an SSH session, which can be used to bypass firewall rules and access services on internal networks that should not be directly reachable. Disabling this capability reduces the risk of the SSH service being abused as a network pivot."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258786'
    STIG_ID = 'ESXI-80-000231'
    Severity = 'medium'
    RuleTitle = 'The ESXi host OpenSLP service must be disabled.'
    Command = {
        $slpdService = $hostServices | Where-Object { $_.Label -eq 'slpd' }
        if ($slpdService.Running -eq $true -or $slpdService.Policy -ne 'off') {
            return 'Fail'
        }
        else {
            return 'Pass'
        }
    }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host must have the OpenSLP (slpd) service disabled as it is a nonessential service with a history of critical vulnerabilities. OpenSLP is used for service discovery and is not required for normal ESXi operation. If the slpd service is running, it presents an unnecessary attack surface. The service should be stopped and its startup policy set to manual."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258788'
    STIG_ID = 'ESXI-80-000233'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must off-load audit records via syslog.'
    Command = {
        $advSettings | Where-Object { $_.Name -eq 'Syslog.global.auditRecord.remoteEnable' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'True'
    Status = ''
    FailComments = "The ESXi host must be configured to off-load audit records to a remote syslog server by setting Syslog.global.auditRecord.remoteEnable to true. If audit records are only stored locally, they may be lost if the host is compromised, rebooted, or experiences a disk failure. Remote transmission ensures that audit data is preserved for analysis and incident response."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258789'
    STIG_ID = 'ESXI-80-000234'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must enable strict x509 verification for SSL syslog endpoints.'
    Command = {
        $advSettings | Where-Object { $_.Name -eq 'Syslog.global.certificate.strictX509Compliance' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'True'
    Status = ''
    FailComments = "The ESXi host must enable strict x509 certificate verification for SSL syslog endpoints by setting Syslog.global.certificate.strictX509Compliance to true. If strict x509 verification is not enabled, the host may accept invalid or self-signed certificates for syslog connections, potentially allowing an attacker to intercept audit log data via a man-in-the-middle attack. This check is not applicable if SSL is not used for any syslog targets."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258790'
    STIG_ID = 'ESXI-80-000235'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must forward audit records containing information to establish what type of events occurred.'
    Command = {
        $advSettings | Where-Object { $_.Name -eq 'Syslog.global.logLevel' } | Select-Object -ExpandProperty Value
    }
    PassResult = 'info'
    Status = ''
    FailComments = "The ESXi host must forward audit records containing sufficient detail by setting Syslog.global.logLevel to 'info'. If the syslog log level is set lower than 'info' (e.g., 'warning' or 'error'), important security events and operational information will not be forwarded to the remote syslog server, reducing visibility into host activity. Note: Verbose logging is acceptable for troubleshooting purposes."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258791'
    STIG_ID = 'ESXI-80-000236'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must not be configured to override virtual machine (VM) configurations.'
    Command = { return $false }
    PassResult = 'True'
    Status = ''
    FailComments = "MANUAL REVIEW REQUIRED: The ESXi host must not be configured to override VM configurations. Verify that /etc/vmware/settings is empty (0 bytes) by running from an ESXi shell: stat -c '%s' /etc/vmware/settings. If the file is not empty, global VM configuration overrides are in place which could modify VM behavior in unintended or insecure ways. This check cannot be automated via PowerCLI."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258792'
    STIG_ID = 'ESXI-80-000237'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must not be configured to override virtual machine (VM) logger settings.'
    Command = { return $false }
    PassResult = 'True'
    Status = ''
    FailComments = "MANUAL REVIEW REQUIRED: The ESXi host must not be configured to override VM logger settings. Verify by running from an ESXi shell: grep '^vmx\.log' /etc/vmware/config. If this command produces any output, vmx.log settings are being overridden globally, which could suppress or redirect VM log output and obscure security-relevant events. This check cannot be automated via PowerCLI."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258793'
    STIG_ID = 'ESXI-80-000238'
    Severity = 'medium'
    RuleTitle = 'The ESXi host must require TPM-based configuration encryption.'
    Command = {
        $esxcli.system.settings.encryption.get.invoke() | Select-Object -ExpandProperty Mode
    }
    PassResult = 'TPM'
    Status = ''
    FailComments = "The ESXi host must require TPM-based configuration encryption to protect the host's configuration secrets using the Trusted Platform Module. If the encryption mode is not set to 'TPM', host configuration data including passwords and cryptographic material may not be adequately protected against offline attacks. Note: If the host does not have a compatible TPM 2.0 chip, this finding is downgraded to a CAT III."
}

$rules += [PSCustomObject]@{
    VULN_ID = 'V-258795'
    STIG_ID = 'ESXI-80-000240'
    Severity = 'medium'
    RuleTitle = 'The ESXi host when using Host Profiles and/or Auto Deploy must use the vSphere Authentication Proxy to protect passwords when adding themselves to Active Directory.'
    Command = { 
        $hostProfile = Get-VMHost | Select Name, ` @{N="HostProfile";E={$_ | Get-VMHostProfile}}, ` @{N="JoinADEnabled";E={($_ | Get-VmHostProfile).ExtensionData.Config.ApplyProfile.Authentication.ActiveDirectory.Enabled}}, ` @{N="JoinDomainMethod";E={(($_ | Get-VMHostProfile).ExtensionData.Config.ApplyProfile.Authentication.ActiveDirectory | Select -ExpandProperty Policy | Where {$_.Id -eq "JoinDomainMethodPolicy"}).Policyoption.Id}}
        if(($hostProfile.JoinADEnabled -eq $true) -and ($hostProfile.JoinDomainMethod -ne "FixedCAMConfigOption")){ 
            return 'Fail'
        }
        else {
            return 'Pass'
        }
     }
    PassResult = 'Pass'
    Status = ''
    FailComments = "The ESXi host must be configured to use dynamic Active Directory domain membership rather than fixed domain membership to allow for secure management of domain credentials. If the host is joined to a domain using fixed credentials, those credentials are stored on the host and can be compromised. Dynamic membership allows the host to obtain temporary credentials from a secure vault, reducing the risk of credential exposure."
}
