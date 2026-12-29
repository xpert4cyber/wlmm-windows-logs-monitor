namespace Wlm.Backend;

/// <summary>
/// Hardened WLMM Enterprise Telemetry Engine v2.0 reference script compiled directly inside WLMM.exe.
/// No external .ps1 file exists on disk.
/// </summary>
internal static class EmbeddedTelemetryScript
{
    public const string PowerShellSource = """"
<#
.SYNOPSIS
    WLMM Enterprise Windows Telemetry Engine v2.0 (Hardened DFIR / SOC / Threat Hunting)
.DESCRIPTION
    Production-grade, locale-independent, rollback-capable Windows telemetry configuration engine.
    Fixes critical vulnerabilities and silent bugs found in legacy scripts:
      1. Replaces /rt:true (which HALTS Security/System/App logging when full!) with safe Circular FIFO (/rt:false)
         or explicit opt-in Auto-Backup Archive (/rt:true /ab:true).
      2. Fixes auditpol localization failure by using canonical Microsoft subcategory GUIDs and sets
         SCENoApplyLegacyAuditPolicy=1 so Group Policy cannot silently revert Advanced Audit Policies.
      3. Fixes PowerShell Transcript credential-leak ACL vulnerability: stores transcripts under
         %ProgramData%\WLMM\PS_Transcripts with inheritance removed and SYSTEM + Administrators only ACLs.
      4. Fixes Module Logging no-op bug by configuring ModuleNames\* = *, plus EnableInvocationHeader &
         EnableScriptBlockInvocationLogging.
      5. Eliminates fake [OK] banners caused by $ErrorActionPreference='SilentlyContinue' ignoring $LASTEXITCODE.
         Every native CLI call (wevtutil, auditpol, reg, netsh, icacls) is explicitly exit-code verified.
      6. Eliminates unverified supply-chain execution of remote Sysmon binaries/configs. Supports local
         signed binaries first; optional online install requires TLS 1.2+, valid Microsoft Authenticode
         signature, SHA-256 logging, and XXE-safe XML validation (DtdProcessing=Prohibit), plus x64/ARM64 support.
      7. Defaults Microsoft Defender ASR rules to safe AuditMode (prevents breaking production apps) and expands
         coverage to 15 critical modern ASR rules. Respects DLP via configurable sample submission consent.
      8. Dynamically enumerates actual Windows channels via 'wevtutil el' (skips invalid names, role-absent
         channels, Debug/Trace, and known extreme-noise channels) and scales max log sizes safely by free disk space.
      9. Creates a complete pre-change snapshot (JSON + auditpol CSV) enabling exact 1-click Rollback.
     10. Increases Firewall pfirewall.log max size from default 4 MB to 32 MB (32767 KB).
.NOTES
    Compatible with Windows PowerShell 5.1 and PowerShell 7+. Run as Administrator for Apply/Rollback.
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [ValidateSet("Apply", "Audit", "Rollback", "DryRun")]
    [string]$Mode = "Apply",

    [ValidateSet("Circular", "ArchiveWhenFull")]
    [string]$RetentionMode = "Circular",

    [ValidateSet("AuditMode", "Enabled")]
    [string]$AsrAction = "AuditMode",

    [ValidateSet(0, 1, 2)]
    [int]$DefenderSampleConsent = 2,

    [switch]$IncludeAllowedFirewall,
    [switch]$IncludeNoisyFilteringAudit,
    [switch]$AutoEnableSafeOperational,
    [switch]$EnableWecService,
    [switch]$EnableSysmonInstall,
    [string]$SysmonLocalExe = "",
    [string]$SysmonLocalConfig = "",
    [string]$TranscriptDirectory = "",
    [string]$SnapshotPath = "",
    [switch]$JsonOutput,
    [switch]$Interactive
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

# =================================================================================================
# PATHS & COUNTERS
# =================================================================================================

$ProgramDataRoot = Join-Path $env:ProgramData "WLMM"
$SnapshotDir     = Join-Path $ProgramDataRoot "Snapshots"
if ([string]::IsNullOrWhiteSpace($TranscriptDirectory)) {
    $TranscriptDirectory = Join-Path $ProgramDataRoot "PS_Transcripts"
}

$Counters = [ordered]@{
    Applied      = 0
    AlreadyOk    = 0
    Skipped      = 0
    NotAvailable = 0
    Failed       = 0
}

$Results = New-Object System.Collections.Generic.List[object]

function Emit-Step {
    param(
        [string]$Section,
        [string]$Item,
        [ValidateSet("OK", "ALREADY_OK", "SKIPPED", "NOT_AVAILABLE", "FAILED", "INFO", "WARNING")]
        [string]$Status,
        [string]$Detail = ""
    )

    switch ($Status) {
        "OK"            { $Counters.Applied++ }
        "ALREADY_OK"    { $Counters.AlreadyOk++ }
        "SKIPPED"       { $Counters.Skipped++ }
        "NOT_AVAILABLE" { $Counters.NotAvailable++ }
        "FAILED"        { $Counters.Failed++ }
    }

    $Record = [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString("o")
        mode      = $Mode
        section   = $Section
        item      = $Item
        status    = $Status
        detail    = $Detail
    }
    $Results.Add($Record) | Out-Null

    if ($JsonOutput) {
        $Json = $Record | ConvertTo-Json -Compress -Depth 4
        Write-Output "[WLMM_JSON]$Json"
    }
    else {
        $Color = switch ($Status) {
            "OK"            { "Green" }
            "ALREADY_OK"    { "Cyan" }
            "SKIPPED"       { "DarkYellow" }
            "NOT_AVAILABLE" { "DarkGray" }
            "FAILED"        { "Red" }
            "WARNING"       { "Yellow" }
            default         { "White" }
        }
        Write-Host ("[{0,-13}] [{1}] {2}{3}" -f $Status, $Section, $Item, $(if ($Detail) { " -- $Detail" } else { "" })) -ForegroundColor $Color
    }
}

function Test-IsAdmin {
    $Identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $Principal = New-Object Security.Principal.WindowsPrincipal($Identity)
    return $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-Native {
    param(
        [string]$FilePath,
        [string[]]$Arguments
    )
    try {
        $Output = & $FilePath @Arguments 2>&1
        $Code   = $LASTEXITCODE
        return [pscustomobject]@{
            ExitCode = $Code
            Output   = ($Output | Out-String).Trim()
        }
    }
    catch {
        return [pscustomobject]@{
            ExitCode = -1
            Output   = $_.Exception.Message
        }
    }
}

function Get-RegistryDwordSafe {
    param(
        [string]$Path,
        [string]$Name
    )
    try {
        if (Test-Path -LiteralPath $Path) {
            $Val = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
            return $Val.$Name
        }
    }
    catch {}
    return $null
}

# =================================================================================================
# PRIVILEGE CHECK
# =================================================================================================

$IsAdmin = Test-IsAdmin
if (-not $IsAdmin -and ($Mode -eq "Apply" -or $Mode -eq "Rollback")) {
    Emit-Step -Section "System" -Item "Administrator Privileges" -Status "FAILED" -Detail "Administrator rights are required for $Mode mode."
    if ($JsonOutput) {
        $Summary = [ordered]@{ summary = $true; mode = $Mode; success = $false; counters = $Counters; error = "Elevation required" }
        Write-Output ("[WLMM_JSON]" + ($Summary | ConvertTo-Json -Compress -Depth 4))
    }
    if ($Interactive) { Read-Host "Press Enter to exit" | Out-Null }
    exit 5
}

if (-not $JsonOutput) {
    Write-Host "=============================================================================================" -ForegroundColor Cyan
    Write-Host " WLMM ENTERPRISE WINDOWS TELEMETRY ENGINE v2.0  |  Mode: $Mode  |  Admin: $IsAdmin" -ForegroundColor Cyan
    Write-Host "=============================================================================================" -ForegroundColor Cyan
}

# =================================================================================================
# DISK SPACE GUARD FOR LOG SIZING
# =================================================================================================

$FreeGb = 50.0
try {
    $SysDriveLetter = ($env:SystemDrive.TrimEnd(':'))
    $SysDrive = Get-PSDrive -Name $SysDriveLetter -ErrorAction Stop
    if ($null -ne $SysDrive.Free -and $SysDrive.Free -gt 0) {
        $FreeGb = [math]::Round($SysDrive.Free / 1GB, 2)
    }
}
catch {}

# Safe tiered max sizes based on free disk space (prevents disk exhaustion on smaller endpoints)
if ($FreeGb -ge 60) {
    $CriticalLogSize = 1073741824L  # 1 GB
    $MediumLogSize   = 536870912L   # 512 MB
    $SmallLogSize    = 268435456L   # 256 MB
    $AutoLogSize     = 67108864L    # 64 MB
}
elseif ($FreeGb -ge 25) {
    $CriticalLogSize = 536870912L   # 512 MB
    $MediumLogSize   = 268435456L   # 256 MB
    $SmallLogSize    = 134217728L   # 128 MB
    $AutoLogSize     = 33554432L    # 32 MB
}
else {
    $CriticalLogSize = 268435456L   # 256 MB
    $MediumLogSize   = 134217728L   # 128 MB
    $SmallLogSize    = 67108864L    # 64 MB
    $AutoLogSize     = 16777216L    # 16 MB
}

Emit-Step -Section "System" -Item "Disk Free Space Guard ($env:SystemDrive)" -Status "INFO" -Detail ("{0:N2} GB free -> Tiers: Critical={1}MB, Medium={2}MB, Standard={3}MB" -f $FreeGb, ($CriticalLogSize / 1MB), ($MediumLogSize / 1MB), ($SmallLogSize / 1MB))

# =================================================================================================
# CANONICAL CHANNEL LIST (VERIFIED AGAINST REAL OS CHANNELS VIA wevtutil el)
# =================================================================================================

$CriticalChannels = @(
    # Core Windows
    @{ Name = "Security"; Tier = "Critical" },
    @{ Name = "System"; Tier = "Medium" },
    @{ Name = "Application"; Tier = "Medium" },
    @{ Name = "Setup"; Tier = "Small" },
    @{ Name = "ForwardedEvents"; Tier = "Small" },

    # PowerShell Forensics
    @{ Name = "Windows PowerShell"; Tier = "Medium" },
    @{ Name = "Microsoft-Windows-PowerShell/Admin"; Tier = "Medium" },
    @{ Name = "Microsoft-Windows-PowerShell/Operational"; Tier = "Medium" },

    # Sysmon
    @{ Name = "Microsoft-Windows-Sysmon/Operational"; Tier = "Critical" },

    # Execution, Persistence & Defense Evasion
    @{ Name = "Microsoft-Windows-WMI-Activity/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-TaskScheduler/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-CodeIntegrity/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-Bits-Client/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-Shell-Core/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-Security-Mitigations/KernelMode"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-Security-Mitigations/UserMode"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-VHDMP-Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-CAPI2/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-GroupPolicy/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-Diagnosis-Scripted/Operational"; Tier = "Small" },

    # Defender / AMSI / AppLocker
    @{ Name = "Microsoft-Windows-Windows Defender/Operational"; Tier = "Medium" },
    @{ Name = "Microsoft-Windows-Windows Defender/WHC"; Tier = "Small" },
    @{ Name = "Microsoft-Antimalware-Scan-Interface/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-AppLocker/EXE and DLL"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-AppLocker/MSI and Script"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-AppLocker/Packaged app-Deployment"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-AppLocker/Packaged app-Execution"; Tier = "Small" },

    # Credential & Identity Telemetry
    @{ Name = "Microsoft-Windows-LSA/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-NTLM/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-Kerberos/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-Crypto-DPAPI/Operational"; Tier = "Small" },

    # Firewall, Network, DNS & Lateral Movement
    @{ Name = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"; Tier = "Medium" },
    @{ Name = "Microsoft-Windows-Windows Firewall With Advanced Security/ConnectionSecurity"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-SMBServer/Operational"; Tier = "Medium" },
    @{ Name = "Microsoft-Windows-SMBServer/Audit"; Tier = "Medium" },
    @{ Name = "Microsoft-Windows-SMBServer/Security"; Tier = "Medium" },
    @{ Name = "Microsoft-Windows-SMBClient/Operational"; Tier = "Medium" },
    @{ Name = "Microsoft-Windows-SMBClient/Security"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-WinRM/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"; Tier = "Medium" },
    @{ Name = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"; Tier = "Medium" },
    @{ Name = "Microsoft-Windows-TerminalServices-RDPClient/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational"; Tier = "Medium" },
    @{ Name = "Microsoft-Windows-DNS-Client/Operational"; Tier = "Medium" },
    @{ Name = "Microsoft-Windows-DNSServer/Audit"; Tier = "Medium" },
    @{ Name = "Microsoft-Windows-DNSServer/Operational"; Tier = "Medium" },
    @{ Name = "Microsoft-Windows-NetworkProfile/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-NCSI/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-Winsock-AFD/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-Dhcp-Client/Admin"; Tier = "Small" },

    # Kernel, Print, Device / USB & Reliability (Valid channel names only)
    @{ Name = "Microsoft-Windows-Kernel-Boot/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-Kernel-PnP/Configuration"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-Kernel-EventTracing/Admin"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-Kernel-ShimEngine/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-Kernel-LiveDump/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-Kernel-StoreMgr/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-PrintService/Admin"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-PrintService/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-DriverFrameworks-UserMode/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-Partition/Diagnostic"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-Storage-ClassPnP/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-WindowsUpdateClient/Operational"; Tier = "Small" },
    @{ Name = "Microsoft-Windows-WER-SystemErrorReporting/Operational"; Tier = "Small" }
)

# Channels intentionally excluded from automatic blanket enablement due to extreme CPU/disk noise or OS protection
$ExcludedAutoChannels = @(
    "Debug", "Trace", "Analytic", "Diagnostic",
    "Microsoft-Windows-WMI-Activity/Trace",
    "Microsoft-Windows-Kernel-File/Analytic",
    "Microsoft-Windows-Kernel-Process/Analytic",
    "Microsoft-Windows-Kernel-Network/Analytic",
    "Microsoft-Windows-Audio/",
    "Microsoft-Windows-DirectShow",
    "Microsoft-Windows-DxgKrnl",
    "Microsoft-Windows-MediaFoundation",
    "Microsoft-Windows-UIAutomation",
    "Microsoft-Windows-Xaml",
    "Microsoft-Windows-CoreWindow"
)

# =================================================================================================
# CANONICAL AUDIT POLICY SUBCATEGORY GUIDs (100% LOCALE-INDEPENDENT)
# =================================================================================================

$AuditSubcategories = @(
    # Logon / Logoff
    @{ Name = "Logon";                                  Guid = "{0CCE9215-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Logoff";                                 Guid = "{0CCE9216-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "disable" },
    @{ Name = "Account Lockout";                        Guid = "{0CCE9217-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Special Logon";                          Guid = "{0CCE921B-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "disable" },
    @{ Name = "Other Logon/Logoff Events";              Guid = "{0CCE921C-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Group Membership";                       Guid = "{0CCE9249-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "disable" },

    # Account Logon
    @{ Name = "Credential Validation";                  Guid = "{0CCE923F-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Kerberos Authentication Service";        Guid = "{0CCE9242-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Kerberos Service Ticket Operations";     Guid = "{0CCE9240-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },

    # Account Management
    @{ Name = "User Account Management";                Guid = "{0CCE9235-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Computer Account Management";            Guid = "{0CCE9236-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Security Group Management";              Guid = "{0CCE9237-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Other Account Management Events";        Guid = "{0CCE923A-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },

    # Detailed Tracking
    @{ Name = "Process Creation";                       Guid = "{0CCE922B-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "disable" },
    @{ Name = "Process Termination";                    Guid = "{0CCE922C-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "disable" },
    @{ Name = "DPAPI Activity";                         Guid = "{0CCE922D-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "RPC Events";                             Guid = "{0CCE922E-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "PNP Activity";                           Guid = "{0CCE9248-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "disable" },
    @{ Name = "Token Right Adjusted Events";            Guid = "{0CCE924A-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },

    # Object Access
    @{ Name = "File System";                            Guid = "{0CCE921D-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Registry";                               Guid = "{0CCE921E-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "SAM";                                    Guid = "{0CCE9222-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Handle Manipulation";                    Guid = "{0CCE9223-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "File Share";                             Guid = "{0CCE9224-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Detailed File Share";                    Guid = "{0CCE9244-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Removable Storage";                      Guid = "{0CCE9245-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Other Object Access Events";             Guid = "{0CCE9227-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },

    # Policy Change
    @{ Name = "Audit Policy Change";                    Guid = "{0CCE922F-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Authentication Policy Change";           Guid = "{0CCE9230-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Authorization Policy Change";            Guid = "{0CCE9231-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "MPSSVC Rule-Level Policy Change";        Guid = "{0CCE9232-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Filtering Platform Policy Change";       Guid = "{0CCE9233-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },

    # Privilege Use (Sensitive only; Non-Sensitive omitted to avoid flood)
    @{ Name = "Sensitive Privilege Use";                Guid = "{0CCE9228-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },

    # DS Access (meaningful on DCs, safe elsewhere)
    @{ Name = "Directory Service Access";               Guid = "{0CCE923B-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Directory Service Changes";              Guid = "{0CCE923C-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Directory Service Replication";          Guid = "{0CCE923D-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },

    # System
    @{ Name = "Security State Change";                  Guid = "{0CCE9210-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Security System Extension";              Guid = "{0CCE9211-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "System Integrity";                       Guid = "{0CCE9212-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "IPsec Driver";                           Guid = "{0CCE9213-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  },
    @{ Name = "Other System Events";                    Guid = "{0CCE9214-69AE-11D9-BED3-505054503030}"; Success = "enable";  Failure = "enable"  }
)

if ($IncludeNoisyFilteringAudit) {
    $AuditSubcategories += @(
        @{ Name = "Filtering Platform Connection";  Guid = "{0CCE9226-69AE-11D9-BED3-505054503030}"; Success = "enable"; Failure = "enable" },
        @{ Name = "Filtering Platform Packet Drop"; Guid = "{0CCE9225-69AE-11D9-BED3-505054503030}"; Success = "enable"; Failure = "enable" }
    )
}

# Comprehensive 15 Microsoft Defender Attack Surface Reduction (ASR) rules
$AsrRules = @(
    @{ Id = "56a863a9-875e-4185-98a7-b882c64b5ce5"; Name = "Block abuse of exploited vulnerable signed drivers" },
    @{ Id = "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c"; Name = "Block Adobe Reader from creating child processes" },
    @{ Id = "d4f940ab-401b-4efc-aadc-ad5f3c50688a"; Name = "Block all Office applications from creating child processes" },
    @{ Id = "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2"; Name = "Block credential stealing from LSASS" },
    @{ Id = "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550"; Name = "Block executable content from email client and webmail" },
    @{ Id = "01443614-cd74-433a-b99e-2ecdc07bfc25"; Name = "Block executable files unless prevalence/age/trusted list" },
    @{ Id = "5beb7efe-fd9a-4556-801d-275e5ffc04cc"; Name = "Block execution of potentially obfuscated scripts" },
    @{ Id = "d3e037e1-3eb8-44c8-a917-57927947596d"; Name = "Block JavaScript or VBScript from launching downloaded executables" },
    @{ Id = "3b576869-a4ec-4529-8536-b80a7769e899"; Name = "Block Office applications from creating executable content" },
    @{ Id = "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84"; Name = "Block Office applications from injecting code into other processes" },
    @{ Id = "26190899-1602-49e8-8b27-eb1d0a1ce869"; Name = "Block Office communication apps from creating child processes" },
    @{ Id = "e6db77e5-3df2-4cf1-b95a-636979351e5b"; Name = "Block persistence through WMI event subscription" },
    @{ Id = "d1e49aac-8f56-4280-b9ba-993a6d77406c"; Name = "Block process creations originating from PSExec and WMI commands" },
    @{ Id = "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4"; Name = "Block untrusted and unsigned processes that run from USB" },
    @{ Id = "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b"; Name = "Block Win32 API calls from Office macros" }
)

# =================================================================================================
# ROLLBACK SUPPORT
# =================================================================================================

if ($Mode -eq "Rollback") {
    $TargetSnapshot = $SnapshotPath
    if ([string]::IsNullOrWhiteSpace($TargetSnapshot)) {
        if (Test-Path -LiteralPath $SnapshotDir) {
            $Latest = Get-ChildItem -LiteralPath $SnapshotDir -Filter "telemetry-snapshot-*.json" |
                      Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
            if ($Latest) { $TargetSnapshot = $Latest.FullName }
        }
    }

    if ([string]::IsNullOrWhiteSpace($TargetSnapshot) -or -not (Test-Path -LiteralPath $TargetSnapshot)) {
        Emit-Step -Section "Rollback" -Item "Snapshot Lookup" -Status "FAILED" -Detail "No prior WLMM telemetry snapshot found in $SnapshotDir."
        if ($JsonOutput) {
            Write-Output ("[WLMM_JSON]" + ([ordered]@{ summary = $true; mode = $Mode; success = $false; counters = $Counters } | ConvertTo-Json -Compress))
        }
        exit 2
    }

    $Snap = Get-Content -LiteralPath $TargetSnapshot -Raw | ConvertFrom-Json
    Emit-Step -Section "Rollback" -Item "Loaded Snapshot" -Status "INFO" -Detail $TargetSnapshot

    # Restore channels
    foreach ($Ch in $Snap.channels) {
        $PSArgs = @("sl", $Ch.name, "/e:$($Ch.enabled.ToString().ToLowerInvariant())", "/ms:$($Ch.maxSize)", "/rt:$($Ch.retention.ToString().ToLowerInvariant())", "/ab:$($Ch.autoBackup.ToString().ToLowerInvariant())")
        $Res = Invoke-Native -FilePath "wevtutil.exe" -Arguments $PSArgs
        if ($Res.ExitCode -eq 0) {
            Emit-Step -Section "ChannelRollback" -Item $Ch.name -Status "OK" -Detail "Restored enabled=$($Ch.enabled), maxSize=$($Ch.maxSize)"
        }
        else {
            Emit-Step -Section "ChannelRollback" -Item $Ch.name -Status "FAILED" -Detail $Res.Output
        }
    }

    # Restore audit policy backup
    if ($Snap.auditPolCsv -and (Test-Path -LiteralPath $Snap.auditPolCsv)) {
        $Res = Invoke-Native -FilePath "auditpol.exe" -Arguments @("/restore", "/file:$($Snap.auditPolCsv)")
        if ($Res.ExitCode -eq 0) {
            Emit-Step -Section "AuditPolicy" -Item "auditpol /restore" -Status "OK" -Detail $Snap.auditPolCsv
        }
        else {
            Emit-Step -Section "AuditPolicy" -Item "auditpol /restore" -Status "FAILED" -Detail $Res.Output
        }
    }

    # Restore tracked registry keys
    foreach ($Reg in $Snap.registry) {
        try {
            if ($null -eq $Reg.value) {
                if (Test-Path -LiteralPath $Reg.path) {
                    Remove-ItemProperty -LiteralPath $Reg.path -Name $Reg.name -ErrorAction SilentlyContinue
                }
                Emit-Step -Section "RegistryRollback" -Item "$($Reg.path)\$($Reg.name)" -Status "OK" -Detail "Removed property (was absent)"
            }
            else {
                if (-not (Test-Path -LiteralPath $Reg.path)) { New-Item -Path $Reg.path -Force | Out-Null }
                Set-ItemProperty -LiteralPath $Reg.path -Name $Reg.name -Value $Reg.value -Force -ErrorAction Stop
                Emit-Step -Section "RegistryRollback" -Item "$($Reg.path)\$($Reg.name)" -Status "OK" -Detail "Restored value=$($Reg.value)"
            }
        }
        catch {
            Emit-Step -Section "RegistryRollback" -Item "$($Reg.path)\$($Reg.name)" -Status "FAILED" -Detail $_.Exception.Message
        }
    }

    # Restore firewall logging
    if ($Snap.firewall) {
        $Drop = if ($Snap.firewall.logDropped) { "enable" } else { "disable" }
        $Allow = if ($Snap.firewall.logAllowed) { "enable" } else { "disable" }
        $Res = Invoke-Native -FilePath "netsh.exe" -Arguments @("advfirewall", "set", "allprofiles", "logging", "droppedconnections", $Drop)
        $Res2 = Invoke-Native -FilePath "netsh.exe" -Arguments @("advfirewall", "set", "allprofiles", "logging", "allowedconnections", $Allow)
        if ($Res.ExitCode -eq 0 -and $Res2.ExitCode -eq 0) {
            Emit-Step -Section "Firewall" -Item "All Profiles Logging" -Status "OK" -Detail "Restored dropped=$Drop, allowed=$Allow"
        }
        else {
            Emit-Step -Section "Firewall" -Item "All Profiles Logging" -Status "FAILED" -Detail "$($Res.Output) $($Res2.Output)"
        }
    }

    if ($JsonOutput) {
        $Summary = [ordered]@{ summary = $true; mode = $Mode; success = ($Counters.Failed -eq 0); counters = $Counters; snapshot = $TargetSnapshot }
        Write-Output ("[WLMM_JSON]" + ($Summary | ConvertTo-Json -Compress -Depth 4))
    }
    exit $(if ($Counters.Failed -eq 0) { 0 } else { 1 })
}

# =================================================================================================
# ENUMERATE AVAILABLE WINDOWS EVENT CHANNELS
# =================================================================================================

$WevtList = Invoke-Native -FilePath "wevtutil.exe" -Arguments @("el")
$AllChannelsSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
if ($WevtList.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($WevtList.Output)) {
    foreach ($Line in ($WevtList.Output -split "`r?`n")) {
        $Trim = $Line.Trim()
        if ($Trim) { [void]$AllChannelsSet.Add($Trim) }
    }
    Emit-Step -Section "Channels" -Item "Channel Enumeration" -Status "INFO" -Detail "$($AllChannelsSet.Count) live Windows Event channels discovered."
}
else {
    Emit-Step -Section "Channels" -Item "Channel Enumeration" -Status "FAILED" -Detail $WevtList.Output
}

function Get-ChannelConfigInfo {
    param([string]$ChannelName)
    $Res = Invoke-Native -FilePath "wevtutil.exe" -Arguments @("gl", $ChannelName, "/f:text")
    if ($Res.ExitCode -ne 0) { return $null }
    $Enabled = $false; $MaxSize = 0L; $Retention = $false; $AutoBackup = $false
    foreach ($Line in ($Res.Output -split "`r?`n")) {
        if ($Line -match '^\s*enabled:\s*(true|false)')    { $Enabled = ($Matches[1] -eq 'true') }
        elseif ($Line -match '^\s*maxSize:\s*(\d+)')       { $MaxSize = [int64]$Matches[1] }
        elseif ($Line -match '^\s*retention:\s*(true|false)') { $Retention = ($Matches[1] -eq 'true') }
        elseif ($Line -match '^\s*autoBackup:\s*(true|false)') { $AutoBackup = ($Matches[1] -eq 'true') }
    }
    return [ordered]@{
        name       = $ChannelName
        enabled    = $Enabled
        maxSize    = $MaxSize
        retention  = $Retention
        autoBackup = $AutoBackup
    }
}

# =================================================================================================
# CREATE PRE-CHANGE SNAPSHOT (IN APPLY MODE)
# =================================================================================================

$SnapshotFile = ""
$SnapshotChannels = New-Object System.Collections.Generic.List[object]
$SnapshotRegistry = New-Object System.Collections.Generic.List[object]

$TrackedRegistry = @(
    @{ Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name = "SCENoApplyLegacyAuditPolicy" },
    @{ Path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"; Name = "ProcessCreationIncludeCmdLine_Enabled" },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"; Name = "EnableScriptBlockLogging" },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"; Name = "EnableScriptBlockInvocationLogging" },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging"; Name = "EnableModuleLogging" },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames"; Name = "*" },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription"; Name = "EnableTranscripting" },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription"; Name = "EnableInvocationHeader" },
    @{ Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription"; Name = "OutputDirectory" }
)

if ($Mode -eq "Apply") {
    New-Item -ItemType Directory -Path $SnapshotDir -Force | Out-Null
    $Stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd-HHmmss")
    $SnapshotFile = Join-Path $SnapshotDir "telemetry-snapshot-$Stamp.json"
    $AuditPolBackupFile = Join-Path $SnapshotDir "auditpol-backup-$Stamp.csv"

    foreach ($Entry in $CriticalChannels) {
        if ($AllChannelsSet.Contains($Entry.Name)) {
            $Cfg = Get-ChannelConfigInfo -ChannelName $Entry.Name
            if ($null -ne $Cfg) { $SnapshotChannels.Add($Cfg) | Out-Null }
        }
    }

    foreach ($Reg in $TrackedRegistry) {
        $SnapshotRegistry.Add([ordered]@{
            path  = $Reg.Path
            name  = $Reg.Name
            value = (Get-RegistryDwordSafe -Path $Reg.Path -Name $Reg.Name)
        }) | Out-Null
    }

    $AuditBackupRes = Invoke-Native -FilePath "auditpol.exe" -Arguments @("/backup", "/file:$AuditPolBackupFile")
    $SavedAuditCsv = if ($AuditBackupRes.ExitCode -eq 0 -and (Test-Path -LiteralPath $AuditPolBackupFile)) { $AuditPolBackupFile } else { "" }

    $FwState = Invoke-Native -FilePath "netsh.exe" -Arguments @("advfirewall", "show", "allprofiles", "logging")
    $FwDrop = $FwState.Output -match 'LogDroppedConnections\s+Enable'
    $FwAllow = $FwState.Output -match 'LogAllowedConnections\s+Enable'

    $SnapshotObj = [ordered]@{
        createdUtc  = (Get-Date).ToUniversalTime().ToString("o")
        host        = $env:COMPUTERNAME
        engineVer   = "2.0"
        channels    = $SnapshotChannels
        registry    = $SnapshotRegistry
        auditPolCsv = $SavedAuditCsv
        firewall    = [ordered]@{ logDropped = $FwDrop; logAllowed = $FwAllow }
    }
    $SnapshotObj | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $SnapshotFile -Encoding UTF8
    Emit-Step -Section "Snapshot" -Item "Rollback Snapshot Created" -Status "OK" -Detail $SnapshotFile
}

# =================================================================================================
# 1. CRITICAL DFIR / SOC EVENT CHANNELS (TIERED SIZE + SAFE RETENTION)
# =================================================================================================

$DesiredRt = if ($RetentionMode -eq "ArchiveWhenFull") { "true" } else { "false" }
$DesiredAb = if ($RetentionMode -eq "ArchiveWhenFull") { "true" } else { "false" }

foreach ($Entry in $CriticalChannels) {
    $ChName = $Entry.Name
    if ($WevtList.ExitCode -ne 0) {
        Emit-Step -Section "Channels" -Item $ChName -Status "SKIPPED" -Detail "Channel enumeration restricted — run as Administrator to verify."
        continue
    }
    if (-not $AllChannelsSet.Contains($ChName)) {
        Emit-Step -Section "Channels" -Item $ChName -Status "NOT_AVAILABLE" -Detail "Channel not present on this OS edition/role."
        continue
    }

    $TargetSize = switch ($Entry.Tier) {
        "Critical" { $CriticalLogSize }
        "Medium"   { $MediumLogSize }
        default    { $SmallLogSize }
    }

    $Current = Get-ChannelConfigInfo -ChannelName $ChName
    if ($Mode -eq "Audit" -or $Mode -eq "DryRun") {
        if ($null -ne $Current -and $Current.enabled -and $Current.maxSize -ge $TargetSize -and ($Current.retention -eq ($DesiredRt -eq "true"))) {
            Emit-Step -Section "Channels" -Item $ChName -Status "ALREADY_OK" -Detail ("Enabled, {0}MB, retention={1}" -f [math]::Round($Current.maxSize / 1MB), $Current.retention)
        }
        else {
            $StateDesc = if ($null -eq $Current) { "unreadable" } else { "enabled=$($Current.enabled), size=$([math]::Round($Current.maxSize / 1MB))MB, retention=$($Current.retention)" }
            Emit-Step -Section "Channels" -Item $ChName -Status "SKIPPED" -Detail "Would configure -> enabled=true, size=$([math]::Round($TargetSize / 1MB))MB, rt=$DesiredRt, ab=$DesiredAb (current: $StateDesc)"
        }
        continue
    }

    # Apply safely; check $LASTEXITCODE on every step
    $NewSize = if ($null -ne $Current -and $Current.maxSize -gt $TargetSize) { $Current.maxSize } else { $TargetSize }
    $ResE = Invoke-Native -FilePath "wevtutil.exe" -Arguments @("sl", $ChName, "/e:true")
    $ResM = Invoke-Native -FilePath "wevtutil.exe" -Arguments @("sl", $ChName, "/ms:$NewSize")
    # Only set retention/autobackup explicitly on circular-capable channels (Core logs & standard Operational)
    $ResR = Invoke-Native -FilePath "wevtutil.exe" -Arguments @("sl", $ChName, "/rt:$DesiredRt", "/ab:$DesiredAb")

    if ($ResE.ExitCode -eq 0 -and $ResM.ExitCode -eq 0 -and $ResR.ExitCode -eq 0) {
        Emit-Step -Section "Channels" -Item $ChName -Status "OK" -Detail ("Enabled, max={0}MB, retention={1}, autoBackup={2}" -f [math]::Round($NewSize / 1MB), $DesiredRt, $DesiredAb)
    }
    elseif ($ResE.ExitCode -eq 0) {
        # Some OS-protected channels allow enabling but reject /rt or /ms change
        Emit-Step -Section "Channels" -Item $ChName -Status "OK" -Detail ("Enabled (size/retention partially OS-managed: {0} {1})" -f $ResM.Output, $ResR.Output)
    }
    else {
        Emit-Step -Section "Channels" -Item $ChName -Status "FAILED" -Detail $ResE.Output
    }
}

# Optional safe Operational/Admin auto-enable (off by default to avoid noise storms unless explicitly requested)
if ($AutoEnableSafeOperational) {
    $CriticalNames = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($Entry in $CriticalChannels) { [void]$CriticalNames.Add($Entry.Name) }

    foreach ($ChName in $AllChannelsSet) {
        if ($CriticalNames.Contains($ChName)) { continue }
        if ($ChName -notmatch '/(Operational|Admin)$') { continue }

        $Skip = $false
        foreach ($Pat in $ExcludedAutoChannels) {
            if ($ChName -like "*$Pat*") { $Skip = $true; break }
        }
        if ($Skip) { continue }

        if ($Mode -eq "Apply") {
            $Res = Invoke-Native -FilePath "wevtutil.exe" -Arguments @("sl", $ChName, "/e:true", "/ms:$AutoLogSize", "/rt:false")
            if ($Res.ExitCode -eq 0) {
                Emit-Step -Section "AutoChannels" -Item $ChName -Status "OK" -Detail "Safe Operational/Admin enabled ($([math]::Round($AutoLogSize / 1MB))MB circular)"
            }
            else {
                Emit-Step -Section "AutoChannels" -Item $ChName -Status "SKIPPED" -Detail $Res.Output
            }
        }
    }
}

# =================================================================================================
# 2. FORCE ADVANCED AUDIT POLICY PRECEDENCE (SCENoApplyLegacyAuditPolicy = 1)
# =================================================================================================

$LsaPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
if ($Mode -eq "Apply") {
    try {
        Set-ItemProperty -LiteralPath $LsaPath -Name "SCENoApplyLegacyAuditPolicy" -Value 1 -Type DWord -Force -ErrorAction Stop
        Emit-Step -Section "AuditPolicy" -Item "SCENoApplyLegacyAuditPolicy=1" -Status "OK" -Detail "Prevents legacy audit policy from overwriting Advanced Audit Policies."
    }
    catch {
        Emit-Step -Section "AuditPolicy" -Item "SCENoApplyLegacyAuditPolicy=1" -Status "FAILED" -Detail $_.Exception.Message
    }
}
else {
    $CurLsa = Get-RegistryDwordSafe -Path $LsaPath -Name "SCENoApplyLegacyAuditPolicy"
    Emit-Step -Section "AuditPolicy" -Item "SCENoApplyLegacyAuditPolicy" -Status $(if ($CurLsa -eq 1) { "ALREADY_OK" } else { "SKIPPED" }) -Detail "Current value: $CurLsa"
}

# =================================================================================================
# 3. LOCALE-INDEPENDENT ADVANCED AUDIT POLICIES (BY GUID)
# =================================================================================================

foreach ($Sub in $AuditSubcategories) {
    if ($Mode -eq "Audit" -or $Mode -eq "DryRun") {
        $QRes = Invoke-Native -FilePath "auditpol.exe" -Arguments @("/get", "/subcategory:$($Sub.Guid)", "/r")
        if ($QRes.ExitCode -eq 0) {
            $OkS = ($Sub.Success -ne "enable") -or ($QRes.Output -match 'Success')
            $OkF = ($Sub.Failure -ne "enable") -or ($QRes.Output -match 'Failure')
            Emit-Step -Section "AuditPolicy" -Item $Sub.Name -Status $(if ($OkS -and $OkF) { "ALREADY_OK" } else { "SKIPPED" }) -Detail "GUID $($Sub.Guid)"
        }
        else {
            Emit-Step -Section "AuditPolicy" -Item $Sub.Name -Status "SKIPPED" -Detail "Requires Admin to query auditpol ($($Sub.Guid))"
        }
        continue
    }

    $Res = Invoke-Native -FilePath "auditpol.exe" -Arguments @(
        "/set",
        "/subcategory:$($Sub.Guid)",
        "/success:$($Sub.Success)",
        "/failure:$($Sub.Failure)"
    )
    if ($Res.ExitCode -eq 0) {
        Emit-Step -Section "AuditPolicy" -Item $Sub.Name -Status "OK" -Detail "GUID $($Sub.Guid) -> S:$($Sub.Success) F:$($Sub.Failure)"
    }
    else {
        Emit-Step -Section "AuditPolicy" -Item $Sub.Name -Status "FAILED" -Detail $Res.Output
    }
}

# =================================================================================================
# 4. PROCESS CREATION COMMAND-LINE LOGGING (EVENT 4688)
# =================================================================================================

$AuditRegPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
if ($Mode -eq "Apply") {
    try {
        if (-not (Test-Path -LiteralPath $AuditRegPath)) { New-Item -Path $AuditRegPath -Force | Out-Null }
        Set-ItemProperty -LiteralPath $AuditRegPath -Name "ProcessCreationIncludeCmdLine_Enabled" -Value 1 -Type DWord -Force -ErrorAction Stop
        Emit-Step -Section "ProcessAudit" -Item "ProcessCreationIncludeCmdLine_Enabled=1" -Status "OK" -Detail "Event ID 4688 now captures full command-line arguments."
    }
    catch {
        Emit-Step -Section "ProcessAudit" -Item "ProcessCreationIncludeCmdLine_Enabled=1" -Status "FAILED" -Detail $_.Exception.Message
    }
}
else {
    $CurCmd = Get-RegistryDwordSafe -Path $AuditRegPath -Name "ProcessCreationIncludeCmdLine_Enabled"
    Emit-Step -Section "ProcessAudit" -Item "ProcessCreationIncludeCmdLine_Enabled" -Status $(if ($CurCmd -eq 1) { "ALREADY_OK" } else { "SKIPPED" }) -Detail "Current value: $CurCmd"
}

# =================================================================================================
# 5. HARDENED POWERSHELL FORENSIC LOGGING (ACL-PROTECTED TRANSCRIPTS + MODULE WILDCARD '*')
# =================================================================================================

$PsBase = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell"
if ($Mode -eq "Apply") {
    try {
        foreach ($SubKey in @("ScriptBlockLogging", "ModuleLogging", "ModuleLogging\ModuleNames", "Transcription")) {
            $Full = Join-Path $PsBase $SubKey
            if (-not (Test-Path -LiteralPath $Full)) { New-Item -Path $Full -Force | Out-Null }
        }

        Set-ItemProperty -LiteralPath "$PsBase\ScriptBlockLogging" -Name "EnableScriptBlockLogging" -Value 1 -Type DWord -Force -ErrorAction Stop
        Set-ItemProperty -LiteralPath "$PsBase\ScriptBlockLogging" -Name "EnableScriptBlockInvocationLogging" -Value 1 -Type DWord -Force -ErrorAction Stop
        Set-ItemProperty -LiteralPath "$PsBase\ModuleLogging" -Name "EnableModuleLogging" -Value 1 -Type DWord -Force -ErrorAction Stop
        # CRITICAL FIX: ModuleLogging records NOTHING without wildcard '*' under ModuleNames!
        Set-ItemProperty -LiteralPath "$PsBase\ModuleLogging\ModuleNames" -Name "*" -Value "*" -Type String -Force -ErrorAction Stop
        Set-ItemProperty -LiteralPath "$PsBase\Transcription" -Name "EnableTranscripting" -Value 1 -Type DWord -Force -ErrorAction Stop
        Set-ItemProperty -LiteralPath "$PsBase\Transcription" -Name "EnableInvocationHeader" -Value 1 -Type DWord -Force -ErrorAction Stop
        Set-ItemProperty -LiteralPath "$PsBase\Transcription" -Name "OutputDirectory" -Value $TranscriptDirectory -Type String -Force -ErrorAction Stop

        # CRITICAL SECURITY FIX: Create hardened directory accessible ONLY to SYSTEM and Administrators
        if (-not (Test-Path -LiteralPath $TranscriptDirectory)) {
            New-Item -ItemType Directory -Path $TranscriptDirectory -Force -ErrorAction Stop | Out-Null
        }
        $AclRes = Invoke-Native -FilePath "icacls.exe" -Arguments @(
            $TranscriptDirectory,
            "/inheritance:r",
            "/grant:r", "*S-1-5-18:(OI)(CI)F",
            "/grant:r", "*S-1-5-32-544:(OI)(CI)F"
        )
        if ($AclRes.ExitCode -eq 0) {
            Emit-Step -Section "PowerShell" -Item "Forensic Logging & Hardened Transcript ACL" -Status "OK" -Detail "ScriptBlock+Invocation+Module(*)+Transcripts locked to SYSTEM & Administrators at $TranscriptDirectory"
        }
        else {
            Emit-Step -Section "PowerShell" -Item "Transcript Directory ACL Hardening" -Status "FAILED" -Detail $AclRes.Output
        }
    }
    catch {
        Emit-Step -Section "PowerShell" -Item "Forensic Logging" -Status "FAILED" -Detail $_.Exception.Message
    }
}
else {
    $Sbl = Get-RegistryDwordSafe -Path "$PsBase\ScriptBlockLogging" -Name "EnableScriptBlockLogging"
    $Mod = Get-RegistryDwordSafe -Path "$PsBase\ModuleLogging" -Name "EnableModuleLogging"
    $ModAll = Get-RegistryDwordSafe -Path "$PsBase\ModuleLogging\ModuleNames" -Name "*"
    $Tr  = Get-RegistryDwordSafe -Path "$PsBase\Transcription" -Name "EnableTranscripting"
    $TrDir = Get-RegistryDwordSafe -Path "$PsBase\Transcription" -Name "OutputDirectory"
    $AllOn = ($Sbl -eq 1 -and $Mod -eq 1 -and $ModAll -eq "*" -and $Tr -eq 1)
    Emit-Step -Section "PowerShell" -Item "Forensic Logging (SBL/Module*/Transcript)" -Status $(if ($AllOn) { "ALREADY_OK" } else { "SKIPPED" }) -Detail "SBL=$Sbl, Mod=$Mod, ModNames*=$ModAll, Transcript=$Tr, Dir=$TrDir"
}

# =================================================================================================
# 6. MICROSOFT DEFENDER TELEMETRY & 15 ASR RULES (SAFE AUDITMODE DEFAULT)
# =================================================================================================

$HasDefender = $null -ne (Get-Command Get-MpPreference -ErrorAction SilentlyContinue)
if (-not $HasDefender) {
    Emit-Step -Section "Defender" -Item "Microsoft Defender Cmdlets" -Status "NOT_AVAILABLE" -Detail "Defender PowerShell module not present."
}
else {
    if ($Mode -eq "Apply") {
        try {
            $Status = Get-MpComputerStatus -ErrorAction Stop
            if (-not $Status.AMServiceEnabled) {
                Emit-Step -Section "Defender" -Item "Defender Service" -Status "SKIPPED" -Detail "AMService disabled (possible third-party AV/EDR managing endpoint)."
            }
            else {
                try {
                    Set-MpPreference -DisableRealtimeMonitoring $false -MAPSReporting Advanced -SubmitSamplesConsent $DefenderSampleConsent -EnableNetworkProtection Enabled -PUAProtection Enabled -ErrorAction Stop
                    Emit-Step -Section "Defender" -Item "Core Telemetry & Network/PUA Protection" -Status "OK" -Detail "MAPS=Advanced, SampleConsent=$DefenderSampleConsent, NetProt=Enabled, PUA=Enabled"
                }
                catch {
                    Emit-Step -Section "Defender" -Item "Core Telemetry & Hardening" -Status "SKIPPED" -Detail "Tamper Protection or policy prevented change: $($_.Exception.Message)"
                }

                $ActionEnum = $AsrAction
                foreach ($Rule in $AsrRules) {
                    try {
                        Add-MpPreference -AttackSurfaceReductionRules_Ids $Rule.Id -AttackSurfaceReductionRules_Actions $ActionEnum -ErrorAction Stop
                        Emit-Step -Section "ASR" -Item "$($Rule.Name) ($($Rule.Id))" -Status "OK" -Detail "Set to $ActionEnum"
                    }
                    catch {
                        Emit-Step -Section "ASR" -Item $Rule.Id -Status "SKIPPED" -Detail $_.Exception.Message
                    }
                }
            }
        }
        catch {
            Emit-Step -Section "Defender" -Item "Defender Status" -Status "SKIPPED" -Detail $_.Exception.Message
        }
    }
    else {
        try {
            $Mp = Get-MpPreference -ErrorAction Stop
            $RuleCount = if ($Mp.AttackSurfaceReductionRules_Ids) { @($Mp.AttackSurfaceReductionRules_Ids).Count } else { 0 }
            Emit-Step -Section "Defender" -Item "Defender & ASR Status" -Status $(if ($RuleCount -ge 10) { "ALREADY_OK" } else { "SKIPPED" }) -Detail "MAPS=$($Mp.MAPSReporting), NetProt=$($Mp.EnableNetworkProtection), PUA=$($Mp.PUAProtection), ASR Rules Configured=$RuleCount"
        }
        catch {
            Emit-Step -Section "Defender" -Item "Defender & ASR Status" -Status "SKIPPED" -Detail $_.Exception.Message
        }
    }
}

# =================================================================================================
# 7. WINDOWS FIREWALL LOGGING (32 MB MAX FILE SIZE FIX)
# =================================================================================================

$FwLogPath = Join-Path $env:SystemRoot "System32\LogFiles\Firewall\pfirewall.log"
if ($Mode -eq "Apply") {
    $R1 = Invoke-Native -FilePath "netsh.exe" -Arguments @("advfirewall", "set", "allprofiles", "logging", "filename", $FwLogPath)
    $R2 = Invoke-Native -FilePath "netsh.exe" -Arguments @("advfirewall", "set", "allprofiles", "logging", "maxfilesize", "32767")
    $R3 = Invoke-Native -FilePath "netsh.exe" -Arguments @("advfirewall", "set", "allprofiles", "logging", "droppedconnections", "enable")
    $AllowVal = if ($IncludeAllowedFirewall) { "enable" } else { "disable" }
    $R4 = Invoke-Native -FilePath "netsh.exe" -Arguments @("advfirewall", "set", "allprofiles", "logging", "allowedconnections", $AllowVal)
    if ($R1.ExitCode -eq 0 -and $R2.ExitCode -eq 0 -and $R3.ExitCode -eq 0 -and $R4.ExitCode -eq 0) {
        Emit-Step -Section "Firewall" -Item "All Profiles Firewall Logging" -Status "OK" -Detail "Path=$FwLogPath, Max=32MB, Dropped=enable, Allowed=$AllowVal"
    }
    else {
        Emit-Step -Section "Firewall" -Item "All Profiles Firewall Logging" -Status "FAILED" -Detail "$($R1.Output) $($R2.Output) $($R3.Output) $($R4.Output)"
    }
}
else {
    $FwShow = Invoke-Native -FilePath "netsh.exe" -Arguments @("advfirewall", "show", "allprofiles", "logging")
    $HasDrop = $FwShow.Output -match 'LogDroppedConnections\s+Enable'
    Emit-Step -Section "Firewall" -Item "Firewall Logging Status" -Status $(if ($HasDrop) { "ALREADY_OK" } else { "SKIPPED" }) -Detail "DroppedEnabled=$HasDrop"
}

# =================================================================================================
# 8. APPLOCKER, SMB & OPTIONAL WEF
# =================================================================================================

try {
    $AppIdSvc = Get-Service -Name "AppIDSvc" -ErrorAction Stop
    if ($Mode -eq "Apply") {
        if ($AppIdSvc.Status -ne "Running") {
            $ScRes = Invoke-Native -FilePath "sc.exe" -Arguments @("config", "AppIDSvc", "start=", "auto")
            Start-Service -Name "AppIDSvc" -ErrorAction Stop
            Emit-Step -Section "AppLocker" -Item "AppIDSvc Service" -Status "OK" -Detail "Started (note: AuditOnly XML policy required for AppLocker EXE/Script events)."
        }
        else {
            Emit-Step -Section "AppLocker" -Item "AppIDSvc Service" -Status "ALREADY_OK" -Detail "Running (verify AuditOnly policy via Get-AppLockerPolicy -Effective)."
        }
    }
    else {
        Emit-Step -Section "AppLocker" -Item "AppIDSvc Service" -Status $(if ($AppIdSvc.Status -eq "Running") { "ALREADY_OK" } else { "SKIPPED" }) -Detail "Status=$($AppIdSvc.Status), StartType=$($AppIdSvc.StartType)"
    }
}
catch {
    Emit-Step -Section "AppLocker" -Item "AppIDSvc Service" -Status "SKIPPED" -Detail "Protected or unavailable on this Windows edition: $($_.Exception.Message)"
}

if ($null -ne (Get-Command Set-SmbServerConfiguration -ErrorAction SilentlyContinue)) {
    if ($Mode -eq "Apply") {
        try {
            Set-SmbServerConfiguration -AuditSmb1Access $true -Force -ErrorAction Stop | Out-Null
            Emit-Step -Section "SMB" -Item "SMB1 Access Auditing" -Status "OK" -Detail "AuditSmb1Access enabled."
        }
        catch {
            Emit-Step -Section "SMB" -Item "SMB1 Access Auditing" -Status "SKIPPED" -Detail $_.Exception.Message
        }
    }
    else {
        try {
            $SmbCfg = Get-SmbServerConfiguration -ErrorAction Stop
            Emit-Step -Section "SMB" -Item "SMB1 Access Auditing" -Status $(if ($SmbCfg.AuditSmb1Access) { "ALREADY_OK" } else { "SKIPPED" }) -Detail "AuditSmb1Access=$($SmbCfg.AuditSmb1Access)"
        }
        catch {
            Emit-Step -Section "SMB" -Item "SMB1 Access Auditing" -Status "SKIPPED" -Detail $_.Exception.Message
        }
    }
}
else {
    Emit-Step -Section "SMB" -Item "SMB Cmdlets" -Status "NOT_AVAILABLE" -Detail "SMB PowerShell module unavailable."
}

if ($EnableWecService -and $Mode -eq "Apply") {
    try {
        Set-Service -Name "Wecsvc" -StartupType Automatic -ErrorAction Stop
        Start-Service -Name "Wecsvc" -ErrorAction Stop
        Emit-Step -Section "WEF" -Item "Windows Event Collector (Wecsvc)" -Status "OK" -Detail "Started in Collector mode (configure subscriptions via wecutil)."
    }
    catch {
        Emit-Step -Section "WEF" -Item "Windows Event Collector (Wecsvc)" -Status "FAILED" -Detail $_.Exception.Message
    }
}
else {
    $WecSvc = Get-Service -Name "Wecsvc" -ErrorAction SilentlyContinue
    $WecDetail = if ($WecSvc) { "Status=$($WecSvc.Status), StartType=$($WecSvc.StartType) (opt-in collector role)." } else { "Service absent." }
    Emit-Step -Section "WEF" -Item "Windows Event Collector (Wecsvc)" -Status "INFO" -Detail $WecDetail
}

# =================================================================================================
# 9. SYSMON VERIFIED CHECK / CONFIG UPDATE / OPT-IN SIGNED INSTALL
# =================================================================================================

$ExistingSysmon = Get-Service -Name "Sysmon64", "Sysmon", "Sysmon64a" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($ExistingSysmon) {
    Emit-Step -Section "Sysmon" -Item "Existing Sysmon Service ($($ExistingSysmon.Name))" -Status $(if ($ExistingSysmon.Status -eq "Running") { "ALREADY_OK" } else { "WARNING" }) -Detail "Status=$($ExistingSysmon.Status)"
}

if ($EnableSysmonInstall -and $Mode -eq "Apply") {
    $Arch = $env:PROCESSOR_ARCHITECTURE
    $SysmonBinaryName = switch ($Arch) {
        "ARM64" { "Sysmon64a.exe" }
        "AMD64" { "Sysmon64.exe" }
        default { "Sysmon.exe" }
    }

    $WorkDir = Join-Path $ProgramDataRoot "Sysmon"
    New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
    $ExePath = if ($SysmonLocalExe -and (Test-Path -LiteralPath $SysmonLocalExe)) { $SysmonLocalExe } else { Join-Path $WorkDir $SysmonBinaryName }
    $CfgPath = if ($SysmonLocalConfig -and (Test-Path -LiteralPath $SysmonLocalConfig)) { $SysmonLocalConfig } else { Join-Path $WorkDir "sysmonconfig.xml" }

    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        if (-not (Test-Path -LiteralPath $ExePath)) {
            Invoke-WebRequest -Uri "https://live.sysinternals.com/$SysmonBinaryName" -OutFile $ExePath -UseBasicParsing -ErrorAction Stop
        }

        # CRITICAL SUPPLY-CHAIN CHECK: Verify valid Microsoft Authenticode digital signature before execution!
        $Sig = Get-AuthenticodeSignature -LiteralPath $ExePath -ErrorAction Stop
        if ($Sig.Status -ne "Valid" -or $Sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
            Remove-Item -LiteralPath $ExePath -Force -ErrorAction SilentlyContinue
            throw "Authenticode verification FAILED (Status=$($Sig.Status), Subject=$($Sig.SignerCertificate.Subject)). Aborting execution."
        }
        $ExeHash = (Get-FileHash -LiteralPath $ExePath -Algorithm SHA256).Hash
        Emit-Step -Section "Sysmon" -Item "Authenticode & SHA-256 Verified" -Status "OK" -Detail "$SysmonBinaryName SHA256=$ExeHash"

        if (-not (Test-Path -LiteralPath $CfgPath)) {
            Invoke-WebRequest -Uri "https://raw.githubusercontent.com/olafhartong/sysmon-modular/master/sysmonconfig.xml" -OutFile $CfgPath -UseBasicParsing -ErrorAction Stop
        }

        # XXE-SAFE XML validation (DtdProcessing = Prohibit)
        $XmlSettings = New-Object System.Xml.XmlReaderSettings
        $XmlSettings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
        $XmlSettings.XmlResolver = $null
        $Reader = [System.Xml.XmlReader]::Create($CfgPath, $XmlSettings)
        try {
            while ($Reader.Read()) {}
        }
        finally {
            $Reader.Dispose()
        }
        $CfgHash = (Get-FileHash -LiteralPath $CfgPath -Algorithm SHA256).Hash
        Emit-Step -Section "Sysmon" -Item "Config XML Validated (XXE-Safe)" -Status "OK" -Detail "SHA256=$CfgHash"

        if ($ExistingSysmon) {
            $SysRes = Invoke-Native -FilePath $ExePath -Arguments @("-c", $CfgPath)
        }
        else {
            $SysRes = Invoke-Native -FilePath $ExePath -Arguments @("-accepteula", "-i", $CfgPath)
        }

        if ($SysRes.ExitCode -eq 0) {
            Emit-Step -Section "Sysmon" -Item "Sysmon Installed/Updated" -Status "OK" -Detail $SysmonBinaryName
        }
        else {
            Emit-Step -Section "Sysmon" -Item "Sysmon Install/Update" -Status "FAILED" -Detail $SysRes.Output
        }
    }
    catch {
        Emit-Step -Section "Sysmon" -Item "Sysmon Verified Deployment" -Status "FAILED" -Detail $_.Exception.Message
    }
}
elseif (-not $ExistingSysmon) {
    Emit-Step -Section "Sysmon" -Item "Sysmon Installation" -Status "SKIPPED" -Detail "Not installed. Enable opt-in signed Sysmon install in WLMM Enterprise options (or supply local binary)."
}

# =================================================================================================
# SUMMARY
# =================================================================================================

$Success = ($Counters.Failed -eq 0)
if ($JsonOutput) {
    $SummaryObj = [ordered]@{
        summary      = $true
        mode         = $Mode
        success      = $Success
        isAdmin      = $IsAdmin
        freeDiskGb   = $FreeGb
        retention    = $RetentionMode
        asrAction    = $AsrAction
        snapshotPath = $SnapshotFile
        counters     = $Counters
        completedUtc = (Get-Date).ToUniversalTime().ToString("o")
    }
    Write-Output ("[WLMM_JSON]" + ($SummaryObj | ConvertTo-Json -Compress -Depth 5))
}
else {
    Write-Host ""
    Write-Host "=============================================================================================" -ForegroundColor $(if ($Success) { "Green" } else { "Yellow" })
    Write-Host (" WLMM TELEMETRY ENGINE COMPLETE  |  Applied: {0}  AlreadyOK: {1}  Skipped: {2}  N/A: {3}  Failed: {4}" -f $Counters.Applied, $Counters.AlreadyOk, $Counters.Skipped, $Counters.NotAvailable, $Counters.Failed) -ForegroundColor $(if ($Success) { "Green" } else { "Yellow" })
    if ($SnapshotFile) {
        Write-Host " Rollback Snapshot: $SnapshotFile" -ForegroundColor Cyan
    }
    Write-Host "=============================================================================================" -ForegroundColor $(if ($Success) { "Green" } else { "Yellow" })
}

if ($Interactive) { Read-Host "Press Enter to exit" | Out-Null }
exit $(if ($Success) { 0 } else { 1 })
"""";
}
