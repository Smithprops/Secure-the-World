<#
.SYNOPSIS
    CyberPatriot hardening for Windows Server 2022 (standalone, member server or DC).
.DESCRIPTION
    Run from an elevated PowerShell:  powershell -ExecutionPolicy Bypass -File .\harden-windows.ps1
    Reads Users.txt next to the script. Format, one per line:   alice   |   bob;admin   |   # comment
    - Baseline sections (audit, password policy, registry, firewall, Defender, updates) default to YES.
    - Anything that removes or disables something (users, services, software, tasks, shares) defaults to NO
      and is asked one item at a time. READ THE README FIRST: required services/users must stay.
    - -Auto applies baseline sections without asking. Destructive items are still asked.
    Backups + transcript go to .\hardening-<timestamp>\ (undo: secedit /configure, auditpol /restore, netsh advfirewall import).
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param([switch]$Auto)

$ErrorActionPreference = 'Continue'
$MinPwLen  = 14
$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$Out = Join-Path $ScriptDir ("hardening-" + (Get-Date -Format yyyyMMdd-HHmmss))
New-Item -ItemType Directory -Path $Out -Force | Out-Null
Start-Transcript -Path "$Out\transcript.log" | Out-Null

$Me   = $env:USERNAME
$IsDC = ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4)

# ---------- helpers ----------
function Head($t) { Write-Host "`n=== $t ===" -ForegroundColor Cyan }
function Ok($t)   { Write-Host "  [+] $t" -ForegroundColor Green }
function Warn($t) { Write-Host "  [!] $t" -ForegroundColor Yellow }
function Bad($t)  { Write-Host "  [x] $t" -ForegroundColor Red }
function Ask([string]$Msg, [bool]$Default = $false) {
    $r = Read-Host ("{0} {1}" -f $Msg, $(if ($Default) { '[Y/n]' } else { '[y/N]' }))
    if ([string]::IsNullOrWhiteSpace($r)) { return $Default }
    return ($r -match '^(y|yes)$')
}
function AskBase([string]$Msg) {   # baseline: default yes, skipped prompt under -Auto
    if ($Auto) { Write-Host "[auto] $Msg" -ForegroundColor DarkCyan; return $true }
    return (Ask $Msg $true)
}
function Reg($Path, $Name, $Value, $Type = 'DWord') {
    try {
        if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
        if ($Type -eq 'DWord') { $Value = [int]$Value }
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
    } catch { Bad "reg $Path\$Name : $($_.Exception.Message)" }
}
function Read-UserList {
    $p = Join-Path $ScriptDir 'Users.txt'
    if (-not (Test-Path $p)) { Bad "Users.txt not found at $p"; return $null }
    $h = @{}   # name -> $true if admin (hashtable keys are case-insensitive)
    foreach ($line in (Get-Content $p)) {
        $l = ($line -replace '#.*$', '').Trim()
        if (-not $l) { continue }
        $n, $r = $l -split '[;:,\s]+', 2
        $h[$n.Trim()] = ($r -match 'admin')
    }
    return $h
}

# ---------- 0. backups ----------
function Backup-State {
    Head "Backup current state to $Out"
    secedit /export /cfg "$Out\secpol-before.inf" | Out-Null
    auditpol /backup /file:"$Out\audit-before.csv" | Out-Null
    netsh advfirewall export "$Out\firewall-before.wfw" | Out-Null
    Get-LocalUser -ErrorAction SilentlyContinue | Select-Object Name, Enabled | Export-Csv "$Out\users-before.csv" -NoTypeInformation
    Get-Service | Select-Object Name, Status, StartType | Export-Csv "$Out\services-before.csv" -NoTypeInformation
    Ok "backups written"
}

# ---------- 1. audit ----------
function Set-Auditing {
    if (-not (AskBase "Enable all audit categories (success+failure), cmd-line logging, bigger event logs?")) { return }
    auditpol /set /category:* /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -eq 0) { Ok "auditpol: all categories success+failure" } else { Bad "auditpol failed" }
    Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' ProcessCreationIncludeCmdLine_Enabled 1
    Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' SCENoApplyLegacyAuditPolicy 1
    wevtutil sl Security    /ms:209715200 | Out-Null
    wevtutil sl System      /ms:104857600 | Out-Null
    wevtutil sl Application /ms:104857600 | Out-Null
    Ok "event log sizes raised"
}

# ---------- 2. password / lockout / user rights ----------
function Set-PasswordPolicy {
    if (-not (AskBase "Apply password, lockout and user-rights policy (min length $MinPwLen)?")) { return }
    if ($IsDC) {
        try {
            Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain).DNSRoot -ComplexityEnabled $true `
                -MinPasswordLength $MinPwLen -PasswordHistoryCount 24 -MaxPasswordAge 60.00:00:00 -MinPasswordAge 1.00:00:00 `
                -LockoutThreshold 5 -LockoutObservationWindow 00:30:00 -LockoutDuration 00:30:00 -ReversibleEncryptionEnabled $false
            Ok "domain password policy set"
        } catch { Bad "AD password policy: $($_.Exception.Message)" }
    }
    # Local policy (also fine on a DC for the user-rights part)
    $inf = @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[System Access]
MinimumPasswordAge = 1
MaximumPasswordAge = 60
MinimumPasswordLength = $MinPwLen
PasswordComplexity = 1
PasswordHistorySize = 24
LockoutBadCount = 5
ResetLockoutCount = 30
LockoutDuration = 30
ClearTextPassword = 0
LSAAnonymousNameLookup = 0
EnableGuestAccount = 0
[Privilege Rights]
SeDenyNetworkLogonRight = *S-1-5-32-546
SeDebugPrivilege = *S-1-5-32-544
SeRemoteShutdownPrivilege = *S-1-5-32-544
SeTakeOwnershipPrivilege = *S-1-5-32-544
SeTcbPrivilege =
SeCreateTokenPrivilege =
SeLockMemoryPrivilege =
"@
    $f = "$Out\harden.inf"
    Set-Content -Path $f -Value $inf -Encoding Unicode
    secedit /configure /db "$Out\harden.sdb" /cfg $f /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null
    if ($LASTEXITCODE -eq 0) { Ok "secedit policy applied" } else { Bad "secedit exit $LASTEXITCODE (see %windir%\security\logs\scesrv.log)" }
}

# ---------- 3. users and groups ----------
function Manage-Users {
    $list = Read-UserList
    if (-not $list) { return }
    if (-not (Ask "Review users/groups against Users.txt now?" $true)) { return }
    if ($IsDC) { Manage-AdUsers $list; return }

    $builtin = 'Administrator', 'Guest', 'DefaultAccount', 'WDAGUtilityAccount'
    foreach ($u in $list.Keys) {
        if (-not (Get-LocalUser -Name $u -ErrorAction SilentlyContinue) -and (Ask "Authorized user '$u' does not exist. Create?")) {
            try { New-LocalUser -Name $u -Password (Read-Host "Password for $u" -AsSecureString) | Out-Null; Ok "created $u" }
            catch { Bad $_.Exception.Message }
        }
    }
    foreach ($acct in Get-LocalUser) {
        $n = $acct.Name
        if ($n -eq 'Guest' -and $acct.Enabled) { Disable-LocalUser $n; Ok "Guest disabled"; continue }
        if ($n -in $builtin) {
            if ($acct.Enabled -and $n -ne $Me -and -not $list.ContainsKey($n) -and (Ask "Built-in '$n' is enabled. Disable?" $true)) { Disable-LocalUser $n; Ok "disabled $n" }
            continue
        }
        if ($list.ContainsKey($n)) { continue }
        if ($n -eq $Me) { Warn "'$n' is you and not in Users.txt - skipped"; continue }
        if (Ask "'$n' is NOT in Users.txt (enabled=$($acct.Enabled)). DELETE account?") { Remove-LocalUser $n; Ok "removed $n" }
        elseif ($acct.Enabled -and (Ask "Disable '$n' instead?" $true)) { Disable-LocalUser $n; Ok "disabled $n" }
    }
    # Administrators: compare with Users.txt
    $admins = @(Get-LocalGroupMember Administrators -ErrorAction SilentlyContinue | Where-Object ObjectClass -eq 'User' | ForEach-Object { $_.Name.Split('\')[-1] })
    foreach ($a in $admins) {
        if ($a -eq 'Administrator' -or $a -eq $Me) { continue }
        if (-not ($list.ContainsKey($a) -and $list[$a]) -and (Ask "'$a' is an Administrator but not marked admin. Remove from Administrators?")) {
            Remove-LocalGroupMember Administrators (Get-LocalGroupMember Administrators | Where-Object { $_.Name.Split('\')[-1] -eq $a }); Ok "removed $a from Administrators"
        }
    }
    foreach ($a in $list.Keys) {
        if ($list[$a] -and $a -notin $admins -and (Get-LocalUser $a -ErrorAction SilentlyContinue) -and (Ask "'$a' should be admin. Add to Administrators?")) {
            Add-LocalGroupMember Administrators $a; Ok "added $a to Administrators"
        }
    }
    # Other privileged groups
    foreach ($g in 'Remote Desktop Users', 'Backup Operators', 'Power Users', 'Network Configuration Operators', 'Remote Management Users', 'Server Operators', 'Account Operators') {
        foreach ($m in @(Get-LocalGroupMember $g -ErrorAction SilentlyContinue | Where-Object ObjectClass -eq 'User')) {
            $mn = $m.Name.Split('\')[-1]
            if ($mn -ne $Me -and (Ask "'$mn' is in '$g'. Remove?")) { Remove-LocalGroupMember $g $m; Ok "removed $mn from $g" }
        }
    }
    # Password hygiene + optional mass reset
    foreach ($u in $list.Keys) {
        if (Get-LocalUser $u -ErrorAction SilentlyContinue) {
            Set-LocalUser $u -PasswordNeverExpires $false -UserMayChangePassword $true
            net user $u /passwordreq:yes | Out-Null
        }
    }
    Ok "authorized users: password required, expiry enabled"
    if (Ask "Set one new password for ALL authorized users except you ($Me)? (use >= $MinPwLen chars, complexity on)") {
        $pw = Read-Host "New password" -AsSecureString
        foreach ($u in $list.Keys) {
            if ($u -eq $Me -or -not (Get-LocalUser $u -ErrorAction SilentlyContinue)) { continue }
            try { Set-LocalUser $u -Password $pw; Ok "password set for $u" } catch { Bad "${u}: $($_.Exception.Message)" }
        }
    }
}
function Manage-AdUsers($list) {
    Import-Module ActiveDirectory -ErrorAction SilentlyContinue
    foreach ($u in Get-ADUser -Filter * -Properties Enabled) {
        $n = $u.SamAccountName
        if ($n -in 'krbtgt', $Me -or $list.ContainsKey($n)) { continue }
        if ($n -eq 'Guest') { if ($u.Enabled) { Disable-ADAccount $u; Ok "Guest disabled" }; continue }
        if (Ask "AD user '$n' (enabled=$($u.Enabled)) not in Users.txt. DELETE?") { Remove-ADUser $u -Confirm:$false; Ok "removed $n" }
        elseif ($u.Enabled -and (Ask "Disable '$n' instead?" $true)) { Disable-ADAccount $u; Ok "disabled $n" }
    }
    foreach ($g in 'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators', 'Server Operators', 'Backup Operators') {
        foreach ($m in @(Get-ADGroupMember $g -ErrorAction SilentlyContinue | Where-Object objectClass -eq 'user')) {
            $n = $m.SamAccountName
            if ($n -in 'Administrator', $Me) { continue }
            if (-not ($list.ContainsKey($n) -and $list[$n]) -and (Ask "'$n' is in '$g' but not marked admin. Remove?")) { Remove-ADGroupMember $g $m -Confirm:$false; Ok "removed $n from $g" }
        }
    }
    foreach ($a in $list.Keys) {
        if ($list[$a] -and -not (Get-ADGroupMember 'Domain Admins' | Where-Object SamAccountName -eq $a) -and (Get-ADUser -Filter "SamAccountName -eq '$a'") -and (Ask "'$a' should be admin. Add to Domain Admins?")) {
            Add-ADGroupMember 'Domain Admins' (Get-ADUser $a); Ok "added $a to Domain Admins"
        }
    }
    if (Ask "Reset password of ALL listed AD users except you ($Me)?") {
        $pw = Read-Host "New password" -AsSecureString
        foreach ($u in $list.Keys) { if ($u -ne $Me) { try { Set-ADAccountPassword $u -Reset -NewPassword $pw; Ok "reset $u" } catch { Bad "${u}: $($_.Exception.Message)" } } }
    }
}

# ---------- 4. registry hardening ----------
function Set-RegistryHardening {
    if (-not (AskBase "Apply registry hardening (LSA, SMB, UAC, AutoRun, NTLM, logging, WinRM, PrintNightmare...)?")) { return }
    # Remote Desktop decision first, so the table doesn't contradict it
    $keepRdp = Ask "Does the README REQUIRE Remote Desktop? (No = disable RDP)" $false
    $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    if ($keepRdp) {
        Reg $ts fDenyTSConnections 0
        Reg "$ts\WinStations\RDP-Tcp" UserAuthentication 1
        Reg "$ts\WinStations\RDP-Tcp" MinEncryptionLevel 3
        Reg "$ts\WinStations\RDP-Tcp" SecurityLayer 2
        Ok "RDP kept, NLA + high encryption required"
    } else {
        Reg $ts fDenyTSConnections 1
        Disable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue
        Ok "RDP disabled"
    }
    $regs = @'
HKLM:\SYSTEM\CurrentControlSet\Control\Lsa|RestrictAnonymous|1
HKLM:\SYSTEM\CurrentControlSet\Control\Lsa|RestrictAnonymousSAM|1
HKLM:\SYSTEM\CurrentControlSet\Control\Lsa|EveryoneIncludesAnonymous|0
HKLM:\SYSTEM\CurrentControlSet\Control\Lsa|NoLMHash|1
HKLM:\SYSTEM\CurrentControlSet\Control\Lsa|LmCompatibilityLevel|5
HKLM:\SYSTEM\CurrentControlSet\Control\Lsa|LimitBlankPasswordUse|1
HKLM:\SYSTEM\CurrentControlSet\Control\Lsa|RunAsPPL|1
HKLM:\SYSTEM\CurrentControlSet\Control\Lsa|DisableDomainCreds|1
HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest|UseLogonCredential|0
HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager|ProtectionMode|1
HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager|SafeDllSearchMode|1
HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters|RestrictNullSessAccess|1
HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters|RequireSecuritySignature|1
HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters|EnableSecuritySignature|1
HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters|EnableForcedLogoff|1
HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters|SMB1|0
HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters|RequireSecuritySignature|1
HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters|EnablePlainTextPassword|0
HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|RequireSignOrSeal|1
HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|SealSecureChannel|1
HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|SignSecureChannel|1
HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|RequireStrongKey|1
HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters|DisablePasswordChange|0
HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters|DisableIPSourceRouting|2
HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters|EnableICMPRedirect|0
HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters|PerformRouterDiscovery|0
HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters|NoNameReleaseOnDemand|1
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableLUA|1
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|ConsentPromptBehaviorAdmin|2
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|ConsentPromptBehaviorUser|0
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|PromptOnSecureDesktop|1
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|FilterAdministratorToken|1
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableInstallerDetection|1
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableSecureUIAPaths|1
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|EnableVirtualization|1
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|DontDisplayLastUserName|1
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|DisableCAD|0
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|InactivityTimeoutSecs|900
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|LocalAccountTokenFilterPolicy|0
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|ShutdownWithoutLogon|0
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|LegalNoticeCaption|Authorized Use Only|String
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System|LegalNoticeText|This system is for authorized users only. Activity is monitored.|String
HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon|AutoAdminLogon|0|String
HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon|CachedLogonsCount|4|String
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|NoDriveTypeAutoRun|255
HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer|NoAutorun|1
HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer|NoAutoplayfornonVolume|1
HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredUI|DisablePasswordReveal|1
HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredUI|EnumerateAdministrators|0
HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer|AlwaysInstallElevated|0
HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection|AllowTelemetry|0
HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint|RestrictDriverInstallationToAdministrators|1
HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint|NoWarningNoElevationOnInstall|0
HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint|UpdatePromptSettings|0
HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient|EnableMulticast|0
HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service|AllowBasic|0
HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service|AllowUnencryptedTraffic|0
HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service|DisableRunAs|1
HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client|AllowBasic|0
HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client|AllowUnencryptedTraffic|0
HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client|AllowDigest|0
HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging|EnableScriptBlockLogging|1
HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging|EnableModuleLogging|1
HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames|*|*|String
HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance|fAllowToGetHelp|0
HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance|fAllowFullControl|0
HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services|fAllowToGetHelp|0
'@
    foreach ($l in ($regs -split "`r?`n")) {
        if (-not $l.Trim()) { continue }
        $p = $l -split '\|'
        Reg $p[0] $p[1] $p[2] $(if ($p.Count -gt 3) { $p[3] } else { 'DWord' })
    }
    Remove-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name DefaultPassword -ErrorAction SilentlyContinue
    try {
        Set-SmbServerConfiguration -EnableSMB1Protocol $false -EnableSMB2Protocol $true -RequireSecuritySignature $true -EnableSecuritySignature $true -Force
        Ok "SMB1 off, SMB signing required"
    } catch { Bad "SMB config: $($_.Exception.Message)" }
    if (Ask "Disable NetBIOS over TCP/IP on all interfaces? (can break old name resolution)" $false) {
        Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' | ForEach-Object { Set-ItemProperty $_.PSPath NetbiosOptions 2 }
        Ok "NetBIOS over TCP/IP disabled"
    }
    Ok "registry hardening applied (reboot recommended)"
}

# ---------- 5. firewall ----------
function Set-Firewall {
    if (AskBase "Enable firewall on all profiles, block unsolicited inbound, log drops?") {
        Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow `
            -LogBlocked True -LogAllowed False -LogMaxSizeKilobytes 16384 -LogFileName '%systemroot%\system32\LogFiles\Firewall\pfirewall.log'
        Ok "firewall on; inbound Block, outbound Allow (outbound Block breaks updates/Defender)"
    }
    # Review custom (ungrouped) enabled inbound allow rules; built-in rules always have a DisplayGroup
    $custom = Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow | Where-Object { -not $_.DisplayGroup }
    foreach ($r in $custom) {
        $pf = $r | Get-NetFirewallPortFilter
        if (Ask "Custom inbound ALLOW rule '$($r.DisplayName)' (proto $($pf.Protocol), port $($pf.LocalPort)). Remove?") { Remove-NetFirewallRule -Name $r.Name; Ok "removed rule" }
    }
    $groups = 'Network Discovery', 'Windows Remote Management', 'Remote Service Management', 'Remote Event Log Management', 'Remote Scheduled Tasks Management', 'Remote Volume Management', 'Windows Management Instrumentation (WMI)', 'Routing and Remote Access'
    if (-not $IsDC) { $groups += 'File and Printer Sharing' }   # a DC needs SMB for SYSVOL/NETLOGON
    foreach ($g in $groups) {
        if (Get-NetFirewallRule -DisplayGroup $g -Enabled True -ErrorAction SilentlyContinue) {
            if (Ask "Firewall group '$g' is enabled. Disable? (check README)") { Disable-NetFirewallRule -DisplayGroup $g; Ok "disabled group $g" }
        }
    }
}

# ---------- 6. Defender ----------
function Set-Defender {
    if (-not (AskBase "Harden Microsoft Defender, remove exclusions, update signatures?")) { return }
    Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -Name DisableAntiSpyware -ErrorAction SilentlyContinue
    Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' -Name DisableRealtimeMonitoring -ErrorAction SilentlyContinue
    try {
        Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false `
            -DisableScriptScanning $false -DisableArchiveScanning $false -DisableEmailScanning $false -DisableRemovableDriveScanning $false `
            -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples -PUAProtection Enabled -EnableNetworkProtection Enabled `
            -CloudBlockLevel High -CheckForSignaturesBeforeRunningScan $true
        $mp = Get-MpPreference
        foreach ($x in @($mp.ExclusionPath))      { if ($x) { Remove-MpPreference -ExclusionPath $x;      Ok "removed exclusion path $x" } }
        foreach ($x in @($mp.ExclusionExtension)) { if ($x) { Remove-MpPreference -ExclusionExtension $x; Ok "removed exclusion ext $x" } }
        foreach ($x in @($mp.ExclusionProcess))   { if ($x) { Remove-MpPreference -ExclusionProcess $x;   Ok "removed exclusion proc $x" } }
        Ok "Defender settings applied"
    } catch { Bad "Defender: $($_.Exception.Message) (Tamper Protection or a 3rd-party AV can block this)" }
    try { Start-Service WinDefend -ErrorAction Stop } catch {}
    Update-MpSignature -ErrorAction SilentlyContinue
    if (Ask "Start a Defender quick scan in the background?" $true) { Start-MpScan -ScanType QuickScan -AsJob | Out-Null; Ok "scan started (Get-MpThreat afterwards)" }
}

# ---------- 7. Windows Update ----------
function Set-Updates {
    if (-not (AskBase "Enable automatic updates and trigger a scan/download/install?")) { return }
    $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    Reg $au NoAutoUpdate 0
    Reg $au AUOptions 4
    Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -Name DisableWindowsUpdateAccess -ErrorAction SilentlyContinue
    foreach ($s in 'wuauserv', 'UsoSvc', 'BITS') { Set-Service $s -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service $s -ErrorAction SilentlyContinue }
    Start-Process UsoClient.exe StartScan -ErrorAction SilentlyContinue
    Start-Process UsoClient.exe StartDownload -ErrorAction SilentlyContinue
    Start-Process UsoClient.exe StartInstall -ErrorAction SilentlyContinue
    Ok "updates enabled; verify in Settings > Windows Update"
}

# ---------- 8. services ----------
function Harden-Services {
    if (-not (Ask "Review risky services? (README may require some)" $true)) { return }
    # name = default answer to "disable?"
    $svc = [ordered]@{
        RemoteRegistry = $true; SNMP = $true; SNMPTRAP = $true; SSDPSRV = $true; upnphost = $true; TlntSvr = $true; simptcp = $true
        WebClient = $true; RpcLocator = $true; XblAuthManager = $true; XblGameSave = $true; XboxNetApiSvc = $true; WMPNetworkSvc = $true
        lltdsvc = $true; irmon = $true; p2psvc = $true; p2pimsvc = $true; PNRPsvc = $true; PNRPAutoReg = $true; TapiSrv = $true
        FTPSVC = $false; W3SVC = $false; SMTPSvc = $false; Spooler = $false; WinRM = $false; RemoteAccess = $false; bthserv = $false
        Fax = $false; icssvc = $false; SharedAccess = $false; MapsBroker = $false; sshd = $false; TeamViewer = $false; AnyDesk = $false
        tvnserver = $false; uvnc_service = $false; vncserver = $false; SCardSvr = $false
    }
    foreach ($name in $svc.Keys) {
        $s = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (-not $s -or ($s.Status -ne 'Running' -and $s.StartType -eq 'Disabled')) { continue }
        Write-Host "  $name ($($s.DisplayName)) status=$($s.Status) start=$($s.StartType)" -ForegroundColor Yellow
        if (Ask "  Stop and disable $name?" $svc[$name]) {
            try { Stop-Service $name -Force -ErrorAction SilentlyContinue; Set-Service $name -StartupType Disabled; Ok "disabled $name" } catch { Bad $_.Exception.Message }
        }
    }
    Warn "Services running from unusual paths (review manually):"
    Get-CimInstance Win32_Service | Where-Object { $_.State -eq 'Running' -and $_.PathName -notmatch 'system32|SysWOW64|Program Files|WinSxS|Windows\\Microsoft\.NET|ProgramData\\Microsoft' } |
        Select-Object Name, PathName | Format-Table -AutoSize -Wrap
}

# ---------- 9. roles / features ----------
function Remove-Features {
    if (-not (Ask "Review risky Windows features/roles?" $true)) { return }
    $names = 'FS-SMB1', 'PowerShell-V2', 'Telnet-Client', 'TFTP-Client', 'SNMP-Service', 'Simple-TCPIP', 'Web-Ftp-Server', 'SMTP-Server', 'XPS-Viewer',
             'Web-DAV-Publishing', 'FS-NFS-Service', 'NFS-Client', 'Web-Server', 'Print-Server'
    foreach ($f in (Get-WindowsFeature -Name $names -ErrorAction SilentlyContinue | Where-Object Installed)) {
        $def = $f.Name -in 'FS-SMB1', 'PowerShell-V2', 'Telnet-Client', 'TFTP-Client'
        if (Ask "Feature '$($f.DisplayName)' ($($f.Name)) is installed. Remove? (check README)" $def) {
            Uninstall-WindowsFeature -Name $f.Name | Out-Null; Ok "removed $($f.Name) (reboot may be needed)"
        }
    }
}

# ---------- 10. software ----------
function Review-Software {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    $apps = Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object DisplayName | Sort-Object DisplayName
    $apps | Select-Object DisplayName, DisplayVersion, Publisher | Export-Csv "$Out\installed-software.csv" -NoTypeInformation
    Ok "full installed list: $Out\installed-software.csv"
    if (-not (Ask "Review installed software for prohibited items?" $true)) { return }
    $bad = 'wireshark|nmap|zenmap|metasploit|netcat|ncat|hashcat|ophcrack|cain|l0phtcrack|burp|nessus|openvas|tor browser|utorrent|bittorrent|qbittorrent|vuze|limewire|frostwire|steam|epic games|discord|minecraft|spotify|teamviewer|anydesk|realvnc|tightvnc|ultravnc|logmein|ccleaner|bleachbit|putty|winscp|filezilla|john the ripper|hydra|aircrack|keylog'
    foreach ($a in ($apps | Where-Object { $_.DisplayName -match $bad })) {
        $cmd = if ($a.QuietUninstallString) { $a.QuietUninstallString } else { $a.UninstallString }
        if (-not $cmd) { Warn "$($a.DisplayName): no uninstall string (delete manually)"; continue }
        if (Ask "Uninstall '$($a.DisplayName)' ($($a.Publisher))? (check README)") {
            Start-Process cmd.exe ("/c " + ($cmd -replace '/I\{','/X{')) -Wait; Ok "ran uninstaller for $($a.DisplayName)"
        }
    }
}

# ---------- 11. persistence / shares / files ----------
function Review-System {
    if (-not (Ask "Review scheduled tasks, startup entries, shares, hosts file?" $true)) { return }
    # non-Microsoft scheduled tasks
    foreach ($t in (Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })) {
        $act = ($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; '
        Write-Host "  Task $($t.TaskPath)$($t.TaskName) [$($t.State)] -> $act" -ForegroundColor Yellow
        if (Ask "  Delete this task?") { Unregister-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -Confirm:$false; Ok "removed task" }
    }
    # Run keys
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                   'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') {
        $item = Get-Item $k -ErrorAction SilentlyContinue
        if (-not $item) { continue }
        foreach ($n in $item.GetValueNames()) {
            Write-Host "  Run entry $k : $n = $($item.GetValue($n))" -ForegroundColor Yellow
            if (Ask "  Remove entry '$n'?") { Remove-ItemProperty $k -Name $n; Ok "removed $n" }
        }
    }
    Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup", "C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" -ErrorAction SilentlyContinue |
        Where-Object Name -ne 'desktop.ini' | ForEach-Object { Warn "Startup folder item: $($_.FullName)" }
    # shares (never touch special shares, or SYSVOL/NETLOGON on a DC)
    foreach ($s in (Get-SmbShare | Where-Object { -not $_.Special -and $_.Name -notin 'NETLOGON', 'SYSVOL' })) {
        if (Ask "Share '$($s.Name)' -> $($s.Path). Remove? (check README)") { Remove-SmbShare -Name $s.Name -Force; Ok "removed share $($s.Name)" }
    }
    # hosts file
    $h = Get-Content "$env:windir\System32\drivers\etc\hosts" | Where-Object { $_.Trim() -and $_ -notmatch '^\s*#' }
    if ($h) { Warn "hosts file has entries:"; $h; if (Ask "Reset hosts file to empty default?") { Copy-Item "$env:windir\System32\drivers\etc\hosts" "$Out\hosts.bak"; Set-Content "$env:windir\System32\drivers\etc\hosts" "# default hosts file" -Encoding Ascii; Ok "hosts reset" } }
}

function Find-Files {
    if (-not (Ask "Search for media / hacking-tool / password files (report only, may take a few minutes)?" $true)) { return }
    $roots = 'C:\Users', 'C:\ProgramData', 'C:\Temp', 'C:\inetpub', 'C:\Program Files', 'C:\Program Files (x86)' | Where-Object { Test-Path $_ }
    $rep = "$Out\file-report.txt"
    Get-ChildItem $roots -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object {
        $_.Extension -match '^\.(mp3|mp4|m4a|avi|mkv|mov|wmv|flac|ogg|wav|mpg|mpeg|torrent)$' -or
        $_.Name -match 'mimikatz|nc\.exe|netcat|pwdump|keylog|hydra|john|cain|crack|password|passwd|creds'
    } | Select-Object FullName, Length | Export-Csv $rep -NoTypeInformation
    Ok "report: $rep  (review before deleting; some files may be forensics-question evidence)"
}

# ---------- run ----------
Write-Host "Windows Server 2022 hardening - DC=$IsDC, user=$Me, auto=$Auto" -ForegroundColor Cyan
Write-Host "Keep this window open; read the README and Forensics Questions BEFORE removing anything." -ForegroundColor Magenta
Backup-State
Set-Auditing
Set-PasswordPolicy
Manage-Users
Set-RegistryHardening
Set-Firewall
Set-Defender
Set-Updates
Harden-Services
Remove-Features
Review-Software
Review-System
Find-Files

Head "Done. Manual checklist"
@(
    "README: confirm required users/services/software were not touched",
    "Forensics questions (answer them before deleting any evidence files)",
    "Reboot, then re-check Defender (Get-MpThreat) and Windows Update",
    "Server roles: IIS/DNS/DHCP/AD/FTP config (anonymous access, zone transfers, etc.) is not handled here",
    "Domain member/DC: a domain GPO can reapply weak settings over local policy - check gpresult /h gp.html",
    "Local Security Policy / gpedit: spot-check anything the scoring report still flags",
    "Backups + log: $Out"
) | ForEach-Object { Write-Host " - $_" }
Stop-Transcript | Out-Null
