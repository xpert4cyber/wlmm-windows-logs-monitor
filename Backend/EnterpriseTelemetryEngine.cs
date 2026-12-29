using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace Wlm.Backend;

/// <summary>
/// Maximum Enterprise Windows Telemetry Engine v5.0 (100% native in-process C# inside WLMM.exe).
/// Automatically scans Windows 10, Windows 11, and Windows Server (2016/2019/2022/2025) for EVERY safe disabled
/// Event Channel (/Operational, /Admin, /Audit, /Security, /Events, /Logs), configures 120 targeted DFIR/Server channels,
/// 50 (+2 optional) verified GUID audit subcategories, CmdLine 4688, NTLM relay/coercion auditing (8001-8004),
/// DC LDAP unsigned-bind diagnostics (2889), RDP logging, MSI Installer forensics, WER crash logging,
/// ACL-hardened PowerShell forensics, SMB1 auditing, Defender Spynet/Network/PUA + ALL 19 official ASR rules
/// (incl. Ransomware, Safe-Mode Reboot &amp; Server Webshell protection), 32 MB Firewall logging,
/// opt-in WinVerifyTrust-verified Sysmon (Schema 4.90 XML), and FULL reversible Rollback Snapshot v5.0.
/// </summary>
public sealed class EnterpriseTelemetryEngine
{
    public sealed record StepEvent(string Timestamp, string Mode, string Section, string Item, string Status, string Detail);

    private readonly WlmState _state;
    private readonly string _snapshotDir;

    private static readonly (string Name, string Tier)[] CriticalChannels =
    [
        ("Security", "Critical"),
        ("System", "Medium"),
        ("Application", "Medium"),
        ("Setup", "Small"),
        ("ForwardedEvents", "Small"),
        ("Windows PowerShell", "Medium"),
        ("Microsoft-Windows-PowerShell/Admin", "Medium"),
        ("Microsoft-Windows-PowerShell/Operational", "Medium"),
        ("Microsoft-Windows-Sysmon/Operational", "Critical"),
        ("Microsoft-Windows-WMI-Activity/Operational", "Small"),
        ("Microsoft-Windows-TaskScheduler/Operational", "Small"),
        ("Microsoft-Windows-CodeIntegrity/Operational", "Small"),
        ("Microsoft-Windows-Bits-Client/Operational", "Small"),
        ("Microsoft-Windows-Shell-Core/Operational", "Small"),
        ("Microsoft-Windows-Security-Mitigations/KernelMode", "Small"),
        ("Microsoft-Windows-Security-Mitigations/UserMode", "Small"),
        ("Microsoft-Windows-VHDMP-Operational", "Small"),
        ("Microsoft-Windows-CAPI2/Operational", "Small"),
        ("Microsoft-Windows-GroupPolicy/Operational", "Small"),
        ("Microsoft-Windows-Diagnosis-Scripted/Operational", "Small"),
        ("Microsoft-Windows-AppXDeploymentServer/Operational", "Small"),
        ("Microsoft-Windows-Backup", "Small"),
        ("Microsoft-Windows-WindowsBackup/ActionCenter", "Small"),
        ("Microsoft-Windows-Windows Defender/Operational", "Medium"),
        ("Microsoft-Windows-Windows Defender/WHC", "Small"),
        ("Microsoft-Antimalware-Scan-Interface/Operational", "Small"),
        ("Microsoft-Windows-AppLocker/EXE and DLL", "Small"),
        ("Microsoft-Windows-AppLocker/MSI and Script", "Small"),
        ("Microsoft-Windows-AppLocker/Packaged app-Deployment", "Small"),
        ("Microsoft-Windows-AppLocker/Packaged app-Execution", "Small"),
        ("Microsoft-Windows-LSA/Operational", "Small"),
        ("Microsoft-Windows-NTLM/Operational", "Small"),
        ("Microsoft-Windows-Kerberos/Operational", "Small"),
        ("Microsoft-Windows-Crypto-DPAPI/Operational", "Small"),
        ("Microsoft-Windows-Winlogon/Operational", "Small"),
        ("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", "Medium"),
        ("Microsoft-Windows-Windows Firewall With Advanced Security/ConnectionSecurity", "Small"),
        ("Microsoft-Windows-SMBServer/Operational", "Medium"),
        ("Microsoft-Windows-SMBServer/Audit", "Medium"),
        ("Microsoft-Windows-SMBServer/Security", "Medium"),
        ("Microsoft-Windows-SMBServer/Connectivity", "Small"),
        ("Microsoft-Windows-SMBClient/Operational", "Medium"),
        ("Microsoft-Windows-SMBClient/Security", "Small"),
        ("Microsoft-Windows-SMBClient/Audit", "Small"),
        ("Microsoft-Windows-SMBClient/Connectivity", "Small"),
        ("Microsoft-Windows-WinRM/Operational", "Small"),
        ("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", "Medium"),
        ("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", "Medium"),
        ("Microsoft-Windows-TerminalServices-RDPClient/Operational", "Small"),
        ("Microsoft-Windows-TerminalServices-SessionBroker/Operational", "Small"),
        ("Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational", "Medium"),
        ("Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Admin", "Small"),
        ("Microsoft-Windows-DNS-Client/Operational", "Medium"),
        ("Microsoft-Windows-DNSServer/Audit", "Medium"),
        ("Microsoft-Windows-DNSServer/Operational", "Medium"),
        ("Microsoft-Windows-NetworkProfile/Operational", "Small"),
        ("Microsoft-Windows-NCSI/Operational", "Small"),
        ("Microsoft-Windows-Winsock-AFD/Operational", "Small"),
        ("Microsoft-Windows-Dhcp-Client/Admin", "Small"),
        ("Microsoft-Windows-Kernel-Boot/Operational", "Small"),
        ("Microsoft-Windows-Kernel-PnP/Configuration", "Small"),
        ("Microsoft-Windows-Kernel-EventTracing/Admin", "Small"),
        ("Microsoft-Windows-Kernel-ShimEngine/Operational", "Small"),
        ("Microsoft-Windows-Kernel-LiveDump/Operational", "Small"),
        ("Microsoft-Windows-Kernel-StoreMgr/Operational", "Small"),
        ("Microsoft-Windows-DeviceSetupManager/Admin", "Small"),
        ("Microsoft-Windows-PrintService/Admin", "Small"),
        ("Microsoft-Windows-PrintService/Operational", "Small"),
        ("Microsoft-Windows-DriverFrameworks-UserMode/Operational", "Small"),
        ("Microsoft-Windows-Partition/Diagnostic", "Small"),
        ("Microsoft-Windows-Storage-ClassPnP/Operational", "Small"),
        ("Microsoft-Windows-WindowsUpdateClient/Operational", "Small"),
        ("Microsoft-Windows-WER-SystemErrorReporting/Operational", "Small"),
        // Windows Server Roles (AD DS, DNS, DHCP, ADCS, Hyper-V, Failover Cluster, IIS, WSUS, File Server, ADFS, NPS/RRAS)
        ("Directory Service", "Critical"),
        ("DFS Replication", "Medium"),
        ("Active Directory Web Services", "Medium"),
        ("DNS Server", "Medium"),
        ("Windows Server Update Services", "Small"),
        ("Microsoft-Windows-DHCP-Server/Operational", "Medium"),
        ("DhcpAdminEvents", "Medium"),
        ("Microsoft-Windows-CertificationAuthority/Operational", "Medium"),
        ("Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational", "Small"),
        ("Microsoft-Windows-Hyper-V-VMMS-Admin", "Medium"),
        ("Microsoft-Windows-Hyper-V-Worker-Admin", "Small"),
        ("Microsoft-Windows-Hyper-V-High-Availability-Admin", "Small"),
        ("Microsoft-Windows-FailoverClustering/Operational", "Medium"),
        ("Microsoft-Windows-IIS-Configuration/Operational", "Medium"),
        ("Microsoft-Windows-IIS-Logging/Logs", "Medium"),
        ("Microsoft-Windows-RemoteAccess-MgmtServer/Operational", "Small"),
        ("Microsoft-Windows-FileServer/Operational", "Medium"),
        ("AD FS/Admin", "Medium"),
        // Extended Windows 10 / 11 (incl. 24H2/25H2/26H2) & Windows Server 2022/2025 DFIR Channels
        ("OpenSSH/Operational", "Medium"),
        ("OpenSSH/Admin", "Small"),
        ("Microsoft-Windows-Sudo/Admin", "Small"),
        ("Microsoft-Windows-LAPS/Operational", "Medium"),
        ("Microsoft-Windows-BitLocker/BitLocker Management", "Medium"),
        ("Microsoft-Windows-BitLocker/BitLocker Operational", "Small"),
        ("Microsoft-Windows-User Profile Service/Operational", "Small"),
        ("Microsoft-Windows-AppModel-Runtime/Admin", "Small"),
        ("Microsoft-Windows-AppxPackaging/Operational", "Small"),
        ("Microsoft-Windows-SmartCard-Audit/Authentication", "Small"),
        ("Microsoft-Windows-Authentication User Interface/Operational", "Small"),
        ("Microsoft-Windows-WebAuthN/Operational", "Small"),
        ("Microsoft-Windows-Biometrics/Operational", "Small"),
        ("Microsoft-Windows-Security-Adminless/Operational", "Small"),
        ("Microsoft-Windows-WMI-Activity/Admin", "Small"),
        ("Microsoft-Windows-AAD/Operational", "Medium"),
        ("Microsoft-Windows-Workplace Join/Admin", "Small"),
        ("Microsoft-Windows-Windows Firewall With Advanced Security/FirewallVerbose", "Small"),
        ("Microsoft-Windows-SMBDirect/Admin", "Small"),
        ("Microsoft-Windows-SmbWitnessClient/Admin", "Small"),
        ("Microsoft-Windows-StorageSpaces-Driver/Operational", "Small"),
        ("Microsoft-Windows-Storage-Tiering/Admin", "Small"),
        ("Microsoft-Windows-VolumeSnapshot-Driver/Operational", "Small"),
        ("Microsoft-Windows-WFP/Operational", "Small"),
        ("Microsoft-Windows-Containers-Ccgt/Operational", "Small"),
        ("Microsoft-Windows-Hyper-V-SynthStor-Admin", "Small"),
        ("Microsoft-Windows-Hyper-V-Integration-Admin", "Small"),
        ("Microsoft-Windows-Hyper-V-Compute-Admin", "Small"),
        ("Microsoft-Windows-RemoteDesktopServices-RemoteFX-SessionHost/Operational", "Small")
    ];

    private static readonly (string Name, string Guid, string Success, string Failure)[] AuditSubcategories =
    [
        ("Logon", "{0CCE9215-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Logoff", "{0CCE9216-69AE-11D9-BED3-505054503030}", "enable", "disable"),
        ("Account Lockout", "{0CCE9217-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("IPsec Main Mode", "{0CCE9218-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Special Logon", "{0CCE921B-69AE-11D9-BED3-505054503030}", "enable", "disable"),
        ("Other Logon/Logoff Events", "{0CCE921C-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Network Policy Server", "{0CCE9243-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Group Membership", "{0CCE9249-69AE-11D9-BED3-505054503030}", "enable", "disable"),
        ("Credential Validation", "{0CCE923F-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Kerberos Authentication Service", "{0CCE9242-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Kerberos Service Ticket Operations", "{0CCE9240-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("User Account Management", "{0CCE9235-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Computer Account Management", "{0CCE9236-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Security Group Management", "{0CCE9237-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Distribution Group Management", "{0CCE9238-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Other Account Management Events", "{0CCE923A-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Process Creation", "{0CCE922B-69AE-11D9-BED3-505054503030}", "enable", "disable"),
        ("Process Termination", "{0CCE922C-69AE-11D9-BED3-505054503030}", "enable", "disable"),
        ("DPAPI Activity", "{0CCE922D-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("RPC Events", "{0CCE922E-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("PNP Activity", "{0CCE9248-69AE-11D9-BED3-505054503030}", "enable", "disable"),
        ("Token Right Adjusted Events", "{0CCE924A-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("File System", "{0CCE921D-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Registry", "{0CCE921E-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Kernel Object", "{0CCE921F-69AE-11D9-BED3-505054503030}", "disable", "enable"),
        ("SAM", "{0CCE9220-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Certification Services", "{0CCE9221-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Application Generated", "{0CCE9222-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Handle Manipulation", "{0CCE9223-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("File Share", "{0CCE9224-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Detailed File Share", "{0CCE9244-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Removable Storage", "{0CCE9245-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Central Policy Staging", "{0CCE9246-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Other Object Access Events", "{0CCE9227-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Audit Policy Change", "{0CCE922F-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Authentication Policy Change", "{0CCE9230-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Authorization Policy Change", "{0CCE9231-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("MPSSVC Rule-Level Policy Change", "{0CCE9232-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Filtering Platform Policy Change", "{0CCE9233-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Sensitive Privilege Use", "{0CCE9228-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Non Sensitive Privilege Use", "{0CCE9229-69AE-11D9-BED3-505054503030}", "disable", "enable"),
        ("Directory Service Access", "{0CCE923B-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Directory Service Changes", "{0CCE923C-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Directory Service Replication", "{0CCE923D-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Detailed Directory Service Replication", "{0CCE923E-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Security State Change", "{0CCE9210-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Security System Extension", "{0CCE9211-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("System Integrity", "{0CCE9212-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("IPsec Driver", "{0CCE9213-69AE-11D9-BED3-505054503030}", "enable", "enable"),
        ("Other System Events", "{0CCE9214-69AE-11D9-BED3-505054503030}", "enable", "enable")
    ];

    // ALL 19 official Microsoft Defender Attack Surface Reduction (ASR) rules (incl. Ransomware, Safe-Mode & Server Webshell!)
    private static readonly (string Id, string Name)[] AsrRules =
    [
        ("56a863a9-875e-4185-98a7-b882c64b5ce5", "Block abuse of exploited vulnerable signed drivers"),
        ("7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c", "Block Adobe Reader from creating child processes"),
        ("d4f940ab-401b-4efc-aadc-ad5f3c50688a", "Block all Office applications from creating child processes"),
        ("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "Block credential stealing from LSASS"),
        ("be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", "Block executable content from email client and webmail"),
        ("01443614-cd74-433a-b99e-2ecdc07bfc25", "Block executable files unless prevalence/age/trusted list"),
        ("5beb7efe-fd9a-4556-801d-275e5ffc04cc", "Block execution of potentially obfuscated scripts"),
        ("d3e037e1-3eb8-44c8-a917-57927947596d", "Block JavaScript or VBScript from launching downloaded executables"),
        ("3b576869-a4ec-4529-8536-b80a7769e899", "Block Office applications from creating executable content"),
        ("75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", "Block Office applications from injecting code into other processes"),
        ("26190899-1602-49e8-8b27-eb1d0a1ce869", "Block Office communication apps from creating child processes"),
        ("e6db77e5-3df2-4cf1-b95a-636979351e5b", "Block persistence through WMI event subscription"),
        ("d1e49aac-8f56-4280-b9ba-993a6d77406c", "Block process creations originating from PSExec and WMI commands"),
        ("b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4", "Block untrusted and unsigned processes that run from USB"),
        ("92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b", "Block Win32 API calls from Office macros"),
        ("c1db55ab-c21a-4637-bb3f-a12568109d35", "Use advanced protection against ransomware"),
        ("33ddedf1-c6e0-47cb-833e-de6133960387", "Block rebooting machine in Safe Mode (ransomware defense)"),
        ("c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb", "Block use of copied or impersonated system tools"),
        ("a8f5898e-1dc8-49a9-9878-85004b8a61e6", "Block Webshell creation for Servers")
    ];

    private static readonly string[] ExcludedAutoTokens =
    [
        "Debug", "Trace", "Analytic", "Diagnostic",
        "Microsoft-Windows-Audio/", "Microsoft-Windows-DirectShow",
        "Microsoft-Windows-DxgKrnl", "Microsoft-Windows-MediaFoundation",
        "Microsoft-Windows-UIAutomation", "Microsoft-Windows-Xaml", "Microsoft-Windows-CoreWindow"
    ];

    private const string DefenderSpynetKey = @"SOFTWARE\Policies\Microsoft\Windows Defender\Spynet";
    private const string DefenderRootPolicy = @"SOFTWARE\Policies\Microsoft\Windows Defender";
    private const string DefenderNetProtKey = @"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection";
    private const string DefenderAsrKey = @"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules";
    private const string SmbServerParamsKey = @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";

    private static List<(string SubKey, string Name)> BuildTrackedRegistry()
    {
        var list = new List<(string, string)>
        {
            (@"SYSTEM\CurrentControlSet\Control\Lsa", "SCENoApplyLegacyAuditPolicy"),
            (@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit", "ProcessCreationIncludeCmdLine_Enabled"),
            (@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging"),
            (@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockInvocationLogging"),
            (@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging", "EnableModuleLogging"),
            (@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames", "*"),
            (@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription", "EnableTranscripting"),
            (@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription", "EnableInvocationHeader"),
            (@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription", "OutputDirectory"),
            (SmbServerParamsKey, "AuditSmb1Access"),
            (DefenderSpynetKey, "SpynetReporting"),
            (DefenderSpynetKey, "SubmitSamplesConsent"),
            (DefenderRootPolicy, "PUAProtection"),
            (DefenderNetProtKey, "EnableNetworkProtection"),
            (@"SOFTWARE\Policies\Microsoft\Windows\Installer", "Logging"),
            (@"SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting", "LoggingDisabled"),
            (@"SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0", "AuditReceivingNTLMTraffic"),
            (@"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters", "AuditNTLMInDomain"),
            (@"SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics", "16 LDAP Interface Events"),
            (@"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", "fEnableLogging")
        };
        foreach (var (id, _) in AsrRules) list.Add((DefenderAsrKey, id));
        return list;
    }

    public static int TargetedChannelCount => CriticalChannels.Length;
    public static int AuditSubcategoryCount => AuditSubcategories.Length;
    public static int AsrRuleCount => AsrRules.Length;

    public static bool IsSafeAutoDiscoverChannel(string chName)
    {
        if (string.IsNullOrWhiteSpace(chName)) return false;
        if (ExcludedAutoTokens.Any(t => chName.Contains(t, StringComparison.OrdinalIgnoreCase))) return false;
        return chName.EndsWith("/Operational", StringComparison.OrdinalIgnoreCase) ||
               chName.EndsWith("/Admin", StringComparison.OrdinalIgnoreCase) ||
               chName.EndsWith("/Audit", StringComparison.OrdinalIgnoreCase) ||
               chName.EndsWith("/Security", StringComparison.OrdinalIgnoreCase) ||
               chName.EndsWith("/Events", StringComparison.OrdinalIgnoreCase) ||
               chName.EndsWith("/Logs", StringComparison.OrdinalIgnoreCase);
    }

    public static (int TotalLive, int DisabledSafeCount) ScanDisabledSafeChannels()
    {
        int total = 0, disabledSafe = 0;
        var critSet = new HashSet<string>(CriticalChannels.Select(c => c.Name), StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var chName in EventLogSession.GlobalSession.GetLogNames())
            {
                if (string.IsNullOrWhiteSpace(chName)) continue;
                total++;
                if (!critSet.Contains(chName) && !IsSafeAutoDiscoverChannel(chName)) continue;
                try
                {
                    using var cfg = new EventLogConfiguration(chName);
                    if (!cfg.IsEnabled) disabledSafe++;
                }
                catch { }
            }
        }
        catch { }
        return (total, disabledSafe);
    }

    public EnterpriseTelemetryEngine(WlmState state)
    {
        _state = state;
        _snapshotDir = Path.Combine(state.DataRoot, "Snapshots");
    }

    public sealed record DisableCheckReport(
        bool HasSnapshot,
        string SnapshotPath,
        int EnabledCoreCount,
        int TotalCoreCount,
        List<string> EnabledItems,
        List<string> AlreadyOffItems,
        string ActionSummary,
        string? SysmonServiceName = null,
        bool SysmonInstalledByWlmm = false,
        List<string>? ExtraActiveItems = null);

    private string SysmonMarkerPath => Path.Combine(_state.DataRoot, "Sysmon", "wlmm-installed.flag");

    public DisableCheckReport BuildDisableVerificationReport()
    {
        var enabled = new List<string>();
        var off = new List<string>();
        var extras = new List<string>();

        void CheckDword(string label, string subKey, string name, int target = 1, List<string>? targetList = null)
        {
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(subKey, false);
                var val = k?.GetValue(name);
                if (val is not null && Convert.ToInt32(val) == target) (targetList ?? enabled).Add(label);
                else if (targetList is null) off.Add(label);
            }
            catch { if (targetList is null) off.Add(label); }
        }

        void CheckStr(string label, string subKey, string name, string target, List<string>? targetList = null)
        {
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(subKey, false);
                var val = k?.GetValue(name)?.ToString();
                if (string.Equals(val, target, StringComparison.OrdinalIgnoreCase)) (targetList ?? enabled).Add(label);
                else if (targetList is null) off.Add(label);
            }
            catch { if (targetList is null) off.Add(label); }
        }

        CheckDword("Process Command-Line Logging (Event 4688)", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit", "ProcessCreationIncludeCmdLine_Enabled");
        CheckDword("Force Advanced Audit Policy (LSA)", @"SYSTEM\CurrentControlSet\Control\Lsa", "SCENoApplyLegacyAuditPolicy");
        CheckDword("PowerShell Script Block Logging (4104)", @"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging");
        CheckDword("PowerShell Module Logging (4103)", @"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging", "EnableModuleLogging");
        CheckStr("PowerShell Module Wildcard (*)", @"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames", "*", "*");
        CheckDword("PowerShell Transcription", @"SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription", "EnableTranscripting");

        // Extra telemetry settings & Sysmon status (shown cleanly in Turn-Off verification!)
        CheckDword("SMB1 Access Auditing", SmbServerParamsKey, "AuditSmb1Access", 1, extras);
        CheckDword("Incoming NTLM Auditing (Event 8004)", @"SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0", "AuditReceivingNTLMTraffic", 2, extras);
        CheckDword("RDP Policy Logging", @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", "fEnableLogging", 1, extras);
        CheckStr("Windows Installer Verbose Logging (MSI)", @"SOFTWARE\Policies\Microsoft\Windows\Installer", "Logging", "voicewarmup", extras);
        try
        {
            using var ak = Registry.LocalMachine.OpenSubKey(DefenderAsrKey, false);
            var asrCount = ak?.GetValueNames().Length ?? 0;
            if (asrCount > 0) extras.Add($"Defender ASR Policy Rules ({asrCount}/{AsrRules.Length})");
        }
        catch { }
        var sysmonSvc = GetExistingSysmonServiceName();
        var sysmonByWlmm = File.Exists(SysmonMarkerPath);
        if (sysmonSvc is not null)
            extras.Add($"Sysmon Sensor ({sysmonSvc}{(sysmonByWlmm ? " · installed by WLMM" : " · pre-existing/external")})");

        // Prefer oldest un-consumed baseline snapshot so re-enabling twice never hides the true pre-WLMM state!
        var snap = ListSnapshots().LastOrDefault() ?? "";
        var hasSnap = !string.IsNullOrEmpty(snap) && File.Exists(snap);
        var summary = hasSnap
            ? $"WLMM baseline snapshot found:\n{snap}\n\nAction: Restore Event Channels (incl. auto-discovered), Audit Policy, ALL Registry/Defender/ASR/SMB/NTLM/RDP/MSI keys, Firewall logging, Services & Sysmon to exact pre-WLMM state, then re-verify every pillar."
            : "No prior WLMM snapshot found.\n\nAction: Safely revert core enterprise logging policies (CmdLine 4688, LSA legacy override, PowerShell SBL/Module/Transcription, SMB1/NTLM/RDP/MSI/WER, Defender Spynet/PUA/NetProt + all 19 ASR policy rules, Firewall logging & optional Sysmon), while keeping Windows EventLog & Defender Real-Time Protection intact.";

        return new DisableCheckReport(hasSnap, snap, enabled.Count, enabled.Count + off.Count, enabled, off, summary, sysmonSvc, sysmonByWlmm, extras);
    }

    public List<string> ListSnapshots()
    {
        if (!Directory.Exists(_snapshotDir)) return [];
        return Directory.GetFiles(_snapshotDir, "telemetry-snapshot-*.json")
            .OrderByDescending(f => f)
            .ToList();
    }

    public async Task<(bool Success, string Summary, int Applied, int AlreadyOk, int Skipped, int NotAvailable, int Failed)> ExecuteAsync(
        EnterpriseApplyRequest req,
        Action<StepEvent> onStep,
        CancellationToken ct)
    {
        return await RunInternalAsync(req, onStep, ct);
    }

    private async Task<(bool Success, string Summary, int Applied, int AlreadyOk, int Skipped, int NotAvailable, int Failed)> RunInternalAsync(
        EnterpriseApplyRequest req,
        Action<StepEvent> onStep,
        CancellationToken ct)
    {
        int applied = 0, alreadyOk = 0, skipped = 0, notAvail = 0, failed = 0;
        var mode = req.DryRun ? "DryRun" : (req.Enable ? "Apply" : "Rollback");

        void Emit(string section, string item, string status, string detail = "")
        {
            switch (status)
            {
                case "OK": applied++; break;
                case "ALREADY_OK": alreadyOk++; break;
                case "SKIPPED": skipped++; break;
                case "NOT_AVAILABLE": notAvail++; break;
                case "FAILED": failed++; break;
            }
            onStep(new StepEvent(DateTimeOffset.UtcNow.ToString("o"), mode, section, item, status, detail));
        }

        if (!_state.IsAdmin && (mode is "Apply" or "Rollback"))
        {
            Emit("System", "Administrator Privileges", "FAILED", "Relaunch WLMM as Administrator inside the app to apply or rollback system policies.");
            return (false, "Administrator elevation required.", applied, alreadyOk, skipped, notAvail, failed);
        }

        if (mode == "Rollback")
        {
            // Step A: Pre-disable verification of current OS logging state
            var preCheck = BuildDisableVerificationReport();
            Emit("PreCheck", "Live OS Verification Before Turn-Off", "INFO",
                $"Detected {preCheck.EnabledCoreCount}/{preCheck.TotalCoreCount} core enterprise logging setting(s) active. Snapshot={(preCheck.HasSnapshot ? "Found" : "None (safe default revert)")}.");
            foreach (var item in preCheck.EnabledItems)
                Emit("PreCheck", item, "INFO", "Currently ENABLED — scheduled to turn off / restore.");

            // Step B: Full baseline snapshot restore OR safe full revert (both handle Sysmon cleanly!)
            if (preCheck.HasSnapshot)
            {
                await Task.Run(() => RunRollback(preCheck.SnapshotPath, req.UninstallSysmonOnDisable, Emit), ct);
            }
            else
            {
                await Task.Run(() => RunSafeDefaultRevert(req.UninstallSysmonOnDisable, Emit), ct);
            }

            // Step C: Mandatory post-disable verification pass (core + Sysmon + ASR!)
            var postCheck = BuildDisableVerificationReport();
            foreach (var item in postCheck.AlreadyOffItems)
                Emit("PostVerify", item, "OK", "VERIFIED OFF");
            foreach (var item in postCheck.EnabledItems)
                Emit("PostVerify", item, "FAILED", "STILL ON (check Group Policy / Tamper Protection / permissions)");

            if (postCheck.SysmonServiceName is not null)
                Emit("PostVerify", $"Sysmon ({postCheck.SysmonServiceName})", req.UninstallSysmonOnDisable ? "FAILED" : "INFO",
                    req.UninstallSysmonOnDisable ? "STILL INSTALLED (check admin privileges or reboot required to finish driver unload)." : "Kept installed per user choice.");
            else
                Emit("PostVerify", "Sysmon Sensor", "OK", "VERIFIED REMOVED / NOT INSTALLED");

            Emit("PostVerify", "Protected OS Services", "ALREADY_OK", "EventLog, WinDefend Real-Time & Security history intentionally kept running/intact.");

            var allOff = postCheck.EnabledCoreCount == 0 && (!req.UninstallSysmonOnDisable || postCheck.SysmonServiceName is null);
            _state.EnterpriseLoggingActive = !allOff && postCheck.EnabledCoreCount == postCheck.TotalCoreCount;
            _state.EnterpriseStatusLabel = allOff
                ? (postCheck.SysmonServiceName is not null ? "DISABLED (Sysmon kept)" : "DISABLED")
                : $"PARTIAL ({postCheck.EnabledCoreCount}/{postCheck.TotalCoreCount})";

            var okRb = allOff && failed == 0;
            var msg = allOff
                ? $"Verified OFF: all {postCheck.TotalCoreCount}/{postCheck.TotalCoreCount} core settings disabled ({applied} restored/reverted)" + (postCheck.SysmonServiceName is null ? ", Sysmon OFF." : " (Sysmon kept).")
                : $"Turn-off incomplete: {postCheck.EnabledCoreCount}/{postCheck.TotalCoreCount} core setting(s) still active, Sysmon={(postCheck.SysmonServiceName ?? "OFF")} ({failed} error(s)).";
            return (okRb, msg, applied, alreadyOk, skipped, notAvail, failed);
        }

        // 0. OS Edition / Server Role Detection (Workstation vs Member Server vs Domain Controller)
        var (roleLabel, isServer, isDc) = TelemetryPostureService.DetectOsRole();
        Emit("System", "Windows OS / Role", "INFO", roleLabel);
        if (isDc)
            Emit("System", "Domain Controller Guard", "INFO", "Circular FIFO & Disk Space Guard active to protect NTDS/SYSVOL volume from log wrap/fill.");
        else if (isServer)
            Emit("System", "Windows Server Mode", "INFO", "AD DS, DNS, DHCP, ADCS, Hyper-V, Failover Clustering, IIS, File Server & ADFS channels included dynamically.");

        // 1. Disk Space Guard
        var sysRoot = Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\";
        double freeGb = 50.0;
        try { freeGb = Math.Round(new DriveInfo(sysRoot).AvailableFreeSpace / (1024.0 * 1024.0 * 1024.0), 2); } catch { }

        long critSize, medSize, smallSize, autoSize;
        if (freeGb >= 60) { critSize = 1073741824L; medSize = 536870912L; smallSize = 268435456L; autoSize = 67108864L; }
        else if (freeGb >= 25) { critSize = 536870912L; medSize = 268435456L; smallSize = 134217728L; autoSize = 33554432L; }
        else { critSize = 268435456L; medSize = 134217728L; smallSize = 67108864L; autoSize = 16777216L; }

        Emit("System", $"Disk Free Space Guard ({sysRoot})", "INFO",
            $"{freeGb:N2} GB free -> Tiers: Critical={critSize / 1048576}MB, Medium={medSize / 1048576}MB, Standard={smallSize / 1048576}MB");

        // 2. Enumerate live Windows Event Channels natively
        var allChannels = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool enumOk = false;
        try
        {
            // Never dispose EventLogSession.GlobalSession singleton!
            foreach (var name in EventLogSession.GlobalSession.GetLogNames())
                if (!string.IsNullOrWhiteSpace(name)) allChannels.Add(name);
            enumOk = true;
            Emit("Channels", "Native Channel Enumeration", "INFO", $"{allChannels.Count} Windows Event channels enumerated in-process.");
        }
        catch (Exception ex)
        {
            Emit("Channels", "Native Channel Enumeration", "SKIPPED", $"Access restricted ({ex.Message}). Run WLMM as Administrator.");
        }

        // 3. Create COMPLETE Rollback Snapshot v4.0 (incl. ALL auto-discovered safe channels!) before any change
        string snapshotPath = "";
        if (mode == "Apply")
        {
            try { snapshotPath = CreateSnapshot(allChannels, req.AutoEnableSafeOperational, Emit); }
            catch (Exception ex) { Emit("Snapshot", "Rollback Snapshot", "FAILED", ex.Message); }
        }

        // 4. Configure all 120 targeted Windows 10/11/Server Event Channels natively
        var wantArchive = string.Equals(req.RetentionMode, "ArchiveWhenFull", StringComparison.OrdinalIgnoreCase);
        await Task.Run(() =>
        {
            foreach (var (chName, tier) in CriticalChannels)
            {
                ct.ThrowIfCancellationRequested();
                if (!enumOk) { Emit("Channels", chName, "SKIPPED", "Cannot inspect channel under restricted token."); continue; }
                if (!allChannels.Contains(chName)) { Emit("Channels", chName, "NOT_AVAILABLE", "Not present on this Windows edition/role."); continue; }

                var targetSize = tier switch { "Critical" => critSize, "Medium" => medSize, _ => smallSize };
                var targetMode = wantArchive ? EventLogMode.AutoBackup : EventLogMode.Circular;
                ConfigureSingleChannel(chName, targetSize, targetMode, mode, Emit);
            }

            // Intelligent Auto-Discovery: scan EVERY remaining channel on THIS OS (Win 10/11/Server/3rd-party)
            // and automatically enable ALL safe disabled /Operational, /Admin, /Audit, /Security, /Events & /Logs channels!
            if (req.AutoEnableSafeOperational && enumOk)
            {
                var critSet = new HashSet<string>(CriticalChannels.Select(c => c.Name), StringComparer.OrdinalIgnoreCase);
                int autoFoundDisabled = 0;
                int autoEnabled = 0;
                foreach (var chName in allChannels)
                {
                    ct.ThrowIfCancellationRequested();
                    if (critSet.Contains(chName) || !IsSafeAutoDiscoverChannel(chName)) continue;

                    try
                    {
                        using var cfg = new EventLogConfiguration(chName);
                        if (!cfg.IsEnabled)
                        {
                            autoFoundDisabled++;
                            if (mode == "Apply")
                            {
                                cfg.IsEnabled = true;
                                if (cfg.MaximumSizeInBytes < autoSize) cfg.MaximumSizeInBytes = autoSize;
                                try { cfg.LogMode = EventLogMode.Circular; } catch { }
                                cfg.SaveChanges();
                                autoEnabled++;
                                Emit("AutoChannels", chName, "OK", $"Auto-discovered & enabled ({autoSize / 1048576}MB Circular)");
                            }
                            else
                            {
                                Emit("AutoChannels", chName, "SKIPPED", "Currently DISABLED (auto-discovery would enable in Apply mode)");
                            }
                        }
                    }
                    catch (Exception ex) { Emit("AutoChannels", chName, "SKIPPED", ex.Message); }
                }
                Emit("AutoChannels", "System-Wide Channel Auto-Discovery Summary", "INFO",
                    mode == "Apply"
                        ? $"Found {autoFoundDisabled} additional safe disabled channel(s) -> enabled {autoEnabled}."
                        : $"Detected {autoFoundDisabled} additional safe disabled channel(s) eligible for auto-enable.");
            }
        }, ct);

        // 5. Force Advanced Audit Policy Precedence + Check LSA Protection (RunAsPPL)
        ApplyOrCheckRegDword(mode, "AuditPolicy", "SCENoApplyLegacyAuditPolicy",
            @"SYSTEM\CurrentControlSet\Control\Lsa", "SCENoApplyLegacyAuditPolicy", 1,
            "Prevents legacy policy from overwriting Advanced Audit Policies.", Emit);
        ReportLsaPplStatus(Emit);

        // 6. 41 Locale-Independent Advanced Audit Policies by GUID (+2 optional noisy Filtering Platform)
        var subs = AuditSubcategories.ToList();
        if (req.IncludeNoisyFilteringAudit)
        {
            subs.Add(("Filtering Platform Connection", "{0CCE9226-69AE-11D9-BED3-505054503030}", "enable", "enable"));
            subs.Add(("Filtering Platform Packet Drop", "{0CCE9225-69AE-11D9-BED3-505054503030}", "enable", "enable"));
        }
        await Task.Run(() =>
        {
            foreach (var (name, guid, s, f) in subs)
            {
                ct.ThrowIfCancellationRequested();
                if (mode == "DryRun")
                {
                    if (TryQueryAuditSubcategoryGuid(guid, out var hasSuccess, out var hasFailure))
                    {
                        var okS = s != "enable" || hasSuccess;
                        var okF = f != "enable" || hasFailure;
                        Emit("AuditPolicy", name, (okS && okF) ? "ALREADY_OK" : "SKIPPED", $"GUID {guid} (S:{hasSuccess}, F:{hasFailure})");
                    }
                    else
                    {
                        var (code, output) = RunSystemTool("auditpol.exe", ["/get", $"/subcategory:{guid}", "/r"]);
                        if (code == 0)
                        {
                            var okS = s != "enable" || MatchesAuditToken(output, isSuccess: true);
                            var okF = f != "enable" || MatchesAuditToken(output, isSuccess: false);
                            Emit("AuditPolicy", name, (okS && okF) ? "ALREADY_OK" : "SKIPPED", $"GUID {guid}");
                        }
                        else Emit("AuditPolicy", name, "SKIPPED", $"Requires Admin to inspect ({guid})");
                    }
                }
                else
                {
                    var (code, output) = RunSystemTool("auditpol.exe", ["/set", $"/subcategory:{guid}", $"/success:{s}", $"/failure:{f}"]);
                    Emit("AuditPolicy", name, code == 0 ? "OK" : "FAILED", code == 0 ? $"GUID {guid} -> S:{s} F:{f}" : output);
                }
            }
        }, ct);

        // 7. Process Creation Command-Line Logging (Event 4688) + MSI Installer & WER Telemetry
        ApplyOrCheckRegDword(mode, "ProcessAudit", "ProcessCreationIncludeCmdLine_Enabled",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
            "ProcessCreationIncludeCmdLine_Enabled", 1,
            "Event ID 4688 captures full command-line arguments.", Emit);
        ApplyOrCheckRegString(mode, "InstallerAudit", "Windows Installer Verbose Logging (MSI)",
            @"SOFTWARE\Policies\Microsoft\Windows\Installer",
            "Logging", "voicewarmup",
            "Logs full MSI installation telemetry including silent/remote msiexec attacks.", Emit);
        ApplyOrCheckRegDword(mode, "CrashTelemetry", "Windows Error Reporting Enabled",
            @"SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting",
            "LoggingDisabled", 0,
            "Ensures WER crash/fault telemetry is not suppressed.", Emit);

        // 8. Hardened PowerShell Forensics (ACL-protected strictly to SYSTEM + Administrators)
        var trDir = string.IsNullOrWhiteSpace(req.TranscriptDirectory)
            ? Path.Combine(_state.DataRoot, "PS_Transcripts")
            : req.TranscriptDirectory;
        ApplyOrCheckPowerShellForensics(mode, trDir, Emit);

        // 9. SMB1, NTLM Relay/Coercion, DC LDAP Unsigned-Bind & RDP Forensic Auditing (zero auth breakage!)
        ApplyOrCheckRegDword(mode, "SMB", "AuditSmb1Access",
            SmbServerParamsKey, "AuditSmb1Access", 1,
            "SMBv1 access attempts are audited for lateral movement / EternalBlue detection.", Emit);
        ApplyOrCheckRegDword(mode, "NTLM", "AuditReceivingNTLMTraffic (Event 8004)",
            @"SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0", "AuditReceivingNTLMTraffic", 2,
            "Logs ALL incoming NTLM traffic (relay/coercion/Responder visibility) without blocking.", Emit);
        ApplyOrCheckRegDword(mode, "RDP", "Terminal Services Forensic Logging",
            @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", "fEnableLogging", 1,
            "Enables Terminal Services / RDP policy logging.", Emit);
        if (isDc)
        {
            ApplyOrCheckRegDword(mode, "ActiveDirectory", "AuditNTLMInDomain (DC Event 8001-8004)",
                @"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters", "AuditNTLMInDomain", 7,
                "Audits all NTLM authentications across the Active Directory domain.", Emit);
            ApplyOrCheckRegDword(mode, "ActiveDirectory", "NTDS 16 LDAP Interface Events (Event 2889)",
                @"SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics", "16 LDAP Interface Events", 2,
                "Logs unsigned & unencrypted LDAP binds on Domain Controller.", Emit);
        }

        // 10. Defender Telemetry + Network Protection + PUA + ALL 19 ASR Rules (incl. Ransomware, Safe-Mode & Webshell!) + Tamper check
        ApplyOrCheckDefenderPolicies(mode, req.AsrAction ?? "AuditMode", req.DefenderSampleConsent, Emit);

        // 11. Windows Firewall Logging (32 MB max file size)
        var fwPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "LogFiles", "Firewall", "pfirewall.log");
        if (mode == "Apply")
        {
            var r1 = RunSystemTool("netsh.exe", ["advfirewall", "set", "allprofiles", "logging", "filename", fwPath]);
            var r2 = RunSystemTool("netsh.exe", ["advfirewall", "set", "allprofiles", "logging", "maxfilesize", "32767"]);
            var r3 = RunSystemTool("netsh.exe", ["advfirewall", "set", "allprofiles", "logging", "droppedconnections", "enable"]);
            var allowVal = req.IncludeAllowedFirewall ? "enable" : "disable";
            var r4 = RunSystemTool("netsh.exe", ["advfirewall", "set", "allprofiles", "logging", "allowedconnections", allowVal]);
            var ok = r1.ExitCode == 0 && r2.ExitCode == 0 && r3.ExitCode == 0 && r4.ExitCode == 0;
            Emit("Firewall", "All Profiles Firewall Logging", ok ? "OK" : "FAILED",
                ok ? $"Path={fwPath}, Max=32MB, Dropped=enable, Allowed={allowVal}" : $"{r1.Output} {r2.Output} {r3.Output} {r4.Output}".Trim());
        }
        else
        {
            var fwShow = RunSystemTool("netsh.exe", ["advfirewall", "show", "allprofiles", "logging"]);
            var hasDrop = fwShow.Output.Contains("LogDroppedConnections", StringComparison.OrdinalIgnoreCase) && fwShow.Output.Contains("Enable", StringComparison.OrdinalIgnoreCase);
            Emit("Firewall", "Firewall Logging Status", (fwShow.ExitCode == 0 && hasDrop) ? "ALREADY_OK" : "SKIPPED",
                fwShow.ExitCode == 0 ? "Inspected via netsh" : "Requires Admin to query");
        }

        // 12. AppLocker Service (AppIDSvc) & Optional WEF (Wecsvc)
        CheckOrStartService(mode, "AppLocker", "AppIDSvc", startIfApply: true, Emit,
            "AppIDSvc started (configure an AuditOnly XML policy for EXE/Script audit events).");
        CheckOrStartService(mode, "WEF", "Wecsvc", startIfApply: req.EnableWecService, Emit,
            "Windows Event Collector role.");

        // 13. Sysmon Deployment (Local binary first OR opt-in HTTPS TLS 1.2+ auto-download + WinVerifyTrust + Built-In Enterprise XML)
        await DeployOrVerifySysmonAsync(mode, req, critSize, Emit, ct);

        // Honest Active / Partial / Off toggle state calculation (don't falsely snap to OFF if 1 OS-protected channel rejects changes!)
        var coreGood = (applied + alreadyOk) >= 20;
        var success = failed == 0;
        if (mode == "Apply")
        {
            if (success) { _state.EnterpriseLoggingActive = true; _state.EnterpriseStatusLabel = "ACTIVE"; }
            else if (coreGood) { _state.EnterpriseLoggingActive = true; _state.EnterpriseStatusLabel = $"PARTIAL ({failed} err)"; }
            else { _state.EnterpriseLoggingActive = false; _state.EnterpriseStatusLabel = "DISABLED"; }
        }

        var summary = $"Mode={mode} | Applied={applied}, AlreadyOK={alreadyOk}, Skipped={skipped}, N/A={notAvail}, Failed={failed}"
            + (snapshotPath.Length > 0 ? $" | Snapshot={Path.GetFileName(snapshotPath)}" : "");
        return (success || (mode == "Apply" && coreGood), summary, applied, alreadyOk, skipped, notAvail, failed);
    }

    private async Task DeployOrVerifySysmonAsync(string mode, EnterpriseApplyRequest req, long sysmonMaxSize, Action<string, string, string, string> emit, CancellationToken ct)
    {
        var existingSvc = GetExistingSysmonServiceName();
        if (mode == "DryRun")
        {
            if (existingSvc is not null)
                emit("Sysmon", $"Sysmon Sensor ({existingSvc})", "ALREADY_OK", "Installed. Toggle ON with Sysmon option checked to update Enterprise Config.");
            else if (req.EnableSysmonInstall)
                emit("Sysmon", "Auto-Download & Install Plan", "INFO", $"Would download Microsoft-signed {GetArchSysmonExeName()} from live.sysinternals.com, verify via WinVerifyTrust + SHA-256, and install with Built-In Enterprise XML (Schema 4.90).");
            else
                emit("Sysmon", "Sysmon Sensor", "SKIPPED", "Not installed. Check 'Auto-Download & Install Sysmon' or supply a local binary.");
            return;
        }

        var hasLocalExe = !string.IsNullOrWhiteSpace(req.SysmonLocalExe) && File.Exists(req.SysmonLocalExe);
        if (!hasLocalExe && !req.EnableSysmonInstall)
        {
            emit("Sysmon", "Sysmon Sensor", existingSvc is not null ? "ALREADY_OK" : "SKIPPED",
                existingSvc is not null ? $"{existingSvc} running/installed." : "Auto-download disabled and no local Sysmon binary selected.");
            return;
        }

        var workDir = Path.Combine(_state.DataRoot, "Sysmon");
        Directory.CreateDirectory(workDir);
        var exeName = GetArchSysmonExeName();
        var exePath = hasLocalExe ? req.SysmonLocalExe! : Path.Combine(workDir, exeName);
        var downloadedTemp = false;

        try
        {
            // Step A: Download from official Microsoft Sysinternals over HTTPS TLS 1.2+ if opt-in and not local
            if (!hasLocalExe)
            {
                var url = $"https://live.sysinternals.com/{exeName}";
                emit("Sysmon", $"Downloading {exeName}", "INFO", url);
                using var handler = new HttpClientHandler { SslProtocols = System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13 };
                using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(45) };
                using var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
                resp.EnsureSuccessStatusCode();
                const long maxBytes = 20 * 1024 * 1024;
                if (resp.Content.Headers.ContentLength is > maxBytes)
                    throw new InvalidOperationException("Downloaded Sysmon file exceeded 20 MB safety cap.");

                await using (var remote = await resp.Content.ReadAsStreamAsync(ct))
                await using (var local = File.Create(exePath))
                {
                    var buffer = new byte[81920];
                    long totalRead = 0;
                    int read;
                    while ((read = await remote.ReadAsync(buffer, ct)) > 0)
                    {
                        totalRead += read;
                        if (totalRead > maxBytes)
                        {
                            local.Close();
                            TryDelete(exePath);
                            throw new InvalidOperationException("Downloaded Sysmon stream exceeded 20 MB safety cap.");
                        }
                        await local.WriteAsync(buffer.AsMemory(0, read), ct);
                    }
                }
                downloadedTemp = true;
            }

            // Step B: FULL Win32 WinVerifyTrust Authenticode chain + O=Microsoft Corporation check + SHA-256!
            var sig = WinVerifyTrustHelper.VerifyMicrosoftAuthenticode(exePath);
            if (!sig.IsValid)
            {
                if (downloadedTemp) TryDelete(exePath);
                emit("Sysmon", "WinVerifyTrust Authenticode Check", "FAILED", sig.Detail);
                return;
            }
            emit("Sysmon", "WinVerifyTrust & SHA-256 Verified", "OK", sig.Detail);

            // Step C: Prepare XML config (custom local XML takes priority; otherwise write built-in Enterprise XML!)
            string cfgPath;
            if (!string.IsNullOrWhiteSpace(req.SysmonLocalConfig) && File.Exists(req.SysmonLocalConfig))
            {
                cfgPath = req.SysmonLocalConfig;
            }
            else
            {
                cfgPath = Path.Combine(workDir, "wlmm-sysmonconfig.xml");
                await File.WriteAllTextAsync(cfgPath, EmbeddedSysmonConfig.Xml, Encoding.UTF8, ct);
            }

            // Step D: XXE-safe XML validation
            var (xmlOk, _, xmlDetail) = WinVerifyTrustHelper.ValidateXmlXxeSafe(cfgPath);
            if (!xmlOk)
            {
                emit("Sysmon", "Sysmon Config XML Validation", "FAILED", xmlDetail);
                return;
            }
            emit("Sysmon", "Enterprise Config XML Validated (XXE-Safe)", "OK", xmlDetail);

            // Step E: Install (-accepteula -i) or update config (-c)
            var args = existingSvc is not null
                ? new[] { "-c", cfgPath }
                : new[] { "-accepteula", "-i", cfgPath };

            var (exitCode, outText) = RunBinary(exePath, args, timeoutMs: 45000);
            if (exitCode == 0)
            {
                if (existingSvc is null)
                {
                    try { File.WriteAllText(SysmonMarkerPath, DateTimeOffset.UtcNow.ToString("o")); } catch { }
                }
                emit("Sysmon", existingSvc is not null ? "Sysmon Config Updated" : "Sysmon Installed + Enterprise Config", "OK",
                    $"{Path.GetFileName(exePath)} {(existingSvc is not null ? "-c" : "-accepteula -i")} {Path.GetFileName(cfgPath)}");
                // Ensure Operational channel is enabled & sized up to 1 GB right after install!
                ConfigureSingleChannel("Microsoft-Windows-Sysmon/Operational", sysmonMaxSize, EventLogMode.Circular, "Apply", emit);
            }
            else
            {
                emit("Sysmon", "Sysmon Install/Update", "FAILED", $"ExitCode={exitCode}: {outText}");
            }
        }
        catch (Exception ex)
        {
            if (downloadedTemp) TryDelete(exePath);
            emit("Sysmon", "Sysmon Auto-Deploy", "FAILED", ex.Message);
        }
    }

    private string CreateSnapshot(HashSet<string> allChannels, bool includeAutoDiscover, Action<string, string, string, string> emit)
    {
        Directory.CreateDirectory(_snapshotDir);

        // Preserve the original un-consumed pre-WLMM baseline snapshot if user clicks ON twice!
        var existingBaseline = ListSnapshots().LastOrDefault();
        if (!string.IsNullOrEmpty(existingBaseline) && File.Exists(existingBaseline))
        {
            emit("Snapshot", "Preserved Original Baseline Snapshot", "ALREADY_OK", existingBaseline);
            return existingBaseline;
        }

        var stamp = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss");
        var jsonPath = Path.Combine(_snapshotDir, $"telemetry-snapshot-{stamp}.json");
        var auditCsv = Path.Combine(_snapshotDir, $"auditpol-backup-{stamp}.csv");

        var chTargets = new HashSet<string>(CriticalChannels.Select(c => c.Name), StringComparer.OrdinalIgnoreCase);
        if (includeAutoDiscover)
        {
            foreach (var name in allChannels)
            {
                if (IsSafeAutoDiscoverChannel(name)) chTargets.Add(name);
            }
        }

        var chList = new List<object>();
        foreach (var name in chTargets)
        {
            if (!allChannels.Contains(name)) continue;
            try
            {
                using var cfg = new EventLogConfiguration(name);
                chList.Add(new { name, enabled = cfg.IsEnabled, maxSize = cfg.MaximumSizeInBytes, mode = cfg.LogMode.ToString() });
            }
            catch { }
        }

        var regList = new List<object>();
        foreach (var (sub, name) in BuildTrackedRegistry())
        {
            object? val = null;
            string kind = "Null";
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(sub, false);
                val = k?.GetValue(name);
                if (val is not null) kind = k!.GetValueKind(name).ToString();
            }
            catch { }
            regList.Add(new { subKey = sub, name, kind, value = val });
        }

        var (acode, _) = RunSystemTool("auditpol.exe", ["/backup", $"/file:{auditCsv}"]);
        var fwState = ParseFirewallLogging(RunSystemTool("netsh.exe", ["advfirewall", "show", "domainprofile", "logging"]).Output);
        var svcList = new[] { "AppIDSvc", "Wecsvc" }.Select(QueryServiceSnapshot).ToList();
        var preSysmon = GetExistingSysmonServiceName();

        var obj = new
        {
            createdUtc = DateTimeOffset.UtcNow,
            host = Environment.MachineName,
            engine = "WLMM-Native-C#-5.0",
            channels = chList,
            registry = regList,
            auditPolCsv = (acode == 0 && File.Exists(auditCsv)) ? auditCsv : "",
            firewall = fwState,
            services = svcList,
            sysmon = new { existed = preSysmon is not null, serviceName = preSysmon ?? "" }
        };
        File.WriteAllText(jsonPath, JsonSerializer.Serialize(obj, new JsonSerializerOptions { WriteIndented = true }));
        emit("Snapshot", $"Full Rollback Snapshot v5.0 Created ({chList.Count} channels)", "OK", jsonPath);
        return jsonPath;
    }

    private void RunRollback(string snapFile, bool uninstallSysmonRequested, Action<string, string, string, string> emit)
    {
        emit("Rollback", "Loaded Baseline Snapshot", "INFO", snapFile);
        using var doc = JsonDocument.Parse(File.ReadAllText(snapFile));
        var root = doc.RootElement;

        // 1. Restore Event Channels
        if (root.TryGetProperty("channels", out var chArr))
        {
            foreach (var ch in chArr.EnumerateArray())
            {
                var name = ch.GetProperty("name").GetString() ?? "";
                var wantEnabled = ch.GetProperty("enabled").GetBoolean();
                if (name.Equals("Security", StringComparison.OrdinalIgnoreCase) && !wantEnabled)
                {
                    emit("ChannelRollback", name, "SKIPPED", "Windows prevents disabling Security channel.");
                    continue;
                }
                try
                {
                    using var cfg = new EventLogConfiguration(name);
                    cfg.IsEnabled = wantEnabled;
                    cfg.MaximumSizeInBytes = ch.GetProperty("maxSize").GetInt64();
                    if (Enum.TryParse<EventLogMode>(ch.GetProperty("mode").GetString(), out var m))
                        try { cfg.LogMode = m; } catch { }
                    cfg.SaveChanges();
                    emit("ChannelRollback", name, "OK", $"Restored enabled={wantEnabled}.");
                }
                catch (Exception ex) { emit("ChannelRollback", name, "FAILED", ex.Message); }
            }
        }

        // 2. Restore auditpol CSV
        if (root.TryGetProperty("auditPolCsv", out var csvEl))
        {
            var csv = csvEl.GetString() ?? "";
            if (!string.IsNullOrWhiteSpace(csv) && File.Exists(csv))
            {
                var (c, o) = RunSystemTool("auditpol.exe", ["/restore", $"/file:{csv}"]);
                emit("AuditPolicy", "auditpol /restore", c == 0 ? "OK" : "FAILED", c == 0 ? csv : o);
            }
        }

        // 3. Restore ALL tracked Registry keys (LSA, Process, PowerShell, SMB, NTLM, LDAP, RDP, MSI, WER, Defender Spynet/PUA/NetProt, 19 ASR rules!)
        if (root.TryGetProperty("registry", out var regArr))
        {
            foreach (var r in regArr.EnumerateArray())
            {
                var sub = r.GetProperty("subKey").GetString() ?? "";
                var name = r.GetProperty("name").GetString() ?? "";
                var valEl = r.GetProperty("value");
                var kindStr = r.TryGetProperty("kind", out var kEl) ? kEl.GetString() ?? "" : "";
                try
                {
                    if (valEl.ValueKind == JsonValueKind.Null)
                    {
                        using var k = Registry.LocalMachine.OpenSubKey(sub, true);
                        k?.DeleteValue(name, throwOnMissingValue: false);
                        emit("RegistryRollback", $"{sub}\\{name}", "OK", "Removed (was absent)");
                    }
                    else
                    {
                        using var k = Registry.LocalMachine.CreateSubKey(sub, true);
                        if (kindStr == "DWord" || valEl.ValueKind == JsonValueKind.Number)
                            k.SetValue(name, valEl.GetInt32(), RegistryValueKind.DWord);
                        else
                            k.SetValue(name, valEl.GetString() ?? "", RegistryValueKind.String);
                        emit("RegistryRollback", $"{sub}\\{name}", "OK", "Restored value");
                    }
                }
                catch (Exception ex) { emit("RegistryRollback", $"{sub}\\{name}", "FAILED", ex.Message); }
            }
        }

        // 4. Restore Firewall logging completely!
        if (root.TryGetProperty("firewall", out var fwEl))
        {
            var drop = fwEl.TryGetProperty("dropped", out var d) && d.GetBoolean() ? "enable" : "disable";
            var allow = fwEl.TryGetProperty("allowed", out var a) && a.GetBoolean() ? "enable" : "disable";
            var maxKb = fwEl.TryGetProperty("maxFileSizeKb", out var m) && m.GetInt32() > 0 ? m.GetInt32().ToString() : "4096";
            var r1 = RunSystemTool("netsh.exe", ["advfirewall", "set", "allprofiles", "logging", "droppedconnections", drop]);
            var r2 = RunSystemTool("netsh.exe", ["advfirewall", "set", "allprofiles", "logging", "allowedconnections", allow]);
            var r3 = RunSystemTool("netsh.exe", ["advfirewall", "set", "allprofiles", "logging", "maxfilesize", maxKb]);
            var ok = r1.ExitCode == 0 && r2.ExitCode == 0 && r3.ExitCode == 0;
            emit("FirewallRollback", "All Profiles Logging", ok ? "OK" : "FAILED", $"dropped={drop}, allowed={allow}, max={maxKb}KB");
        }

        // 5. Restore Services (AppIDSvc / Wecsvc) start mode & state
        if (root.TryGetProperty("services", out var svcArr))
        {
            foreach (var s in svcArr.EnumerateArray())
            {
                var name = s.GetProperty("name").GetString() ?? "";
                var existed = s.GetProperty("existed").GetBoolean();
                if (!existed) continue;
                var startType = s.GetProperty("startType").GetString() ?? "";
                var wasRunning = s.GetProperty("running").GetBoolean();
                if (!wasRunning) RunSystemTool("sc.exe", ["stop", name]);
                if (startType is "2" or "3" or "4")
                {
                    var scStart = startType switch { "2" => "auto", "3" => "demand", _ => "disabled" };
                    RunSystemTool("sc.exe", ["config", name, "start=", scStart]);
                }
                emit("ServiceRollback", name, "OK", $"Restored startType={startType}, running={wasRunning}");
            }
        }

        // 6. Uninstall Sysmon if requested OR if it did NOT exist in the original baseline snapshot!
        bool sysmonWasAbsent = root.TryGetProperty("sysmon", out var smEl) &&
                               smEl.TryGetProperty("existed", out var exEl) && !exEl.GetBoolean();
        if (uninstallSysmonRequested || sysmonWasAbsent || File.Exists(SysmonMarkerPath))
        {
            UninstallOrDisableSysmon(emit);
        }

        // 7. Archive consumed snapshot into AppliedHistory so next toggle-ON records a fresh accurate baseline!
        try
        {
            var histDir = Path.Combine(_snapshotDir, "AppliedHistory");
            Directory.CreateDirectory(histDir);
            var dest = Path.Combine(histDir, Path.GetFileName(snapFile));
            if (File.Exists(dest)) File.Delete(dest);
            File.Move(snapFile, dest);
            emit("Snapshot", "Archived Consumed Snapshot", "OK", dest);
        }
        catch { }
    }

    private void RunSafeDefaultRevert(bool uninstallSysmonRequested, Action<string, string, string, string> emit)
    {
        emit("Rollback", "Safe Revert Mode", "INFO", "Reverting all enterprise telemetry registry/Defender/ASR/Firewall policies (no baseline snapshot present).");

        void RemoveReg(string subKey, string name, string label)
        {
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(subKey, writable: true);
                if (k?.GetValue(name) is not null)
                {
                    k.DeleteValue(name, throwOnMissingValue: false);
                    emit("RegistryRevert", label, "OK", $"Removed HKLM\\{subKey}\\{name}");
                }
                else
                {
                    emit("RegistryRevert", label, "ALREADY_OK", "Already absent.");
                }
            }
            catch (Exception ex) { emit("RegistryRevert", label, "FAILED", ex.Message); }
        }

        RemoveReg(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit", "ProcessCreationIncludeCmdLine_Enabled", "Process Command-Line Logging (4688)");
        RemoveReg(@"SYSTEM\CurrentControlSet\Control\Lsa", "SCENoApplyLegacyAuditPolicy", "Force Advanced Audit Policy (LSA)");
        RemoveReg(@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging", "PowerShell ScriptBlock Logging (4104)");
        RemoveReg(@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockInvocationLogging", "PowerShell ScriptBlock Invocation");
        RemoveReg(@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging", "EnableModuleLogging", "PowerShell Module Logging (4103)");
        RemoveReg(@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames", "*", "PowerShell Module Wildcard (*)");
        RemoveReg(@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription", "EnableTranscripting", "PowerShell Transcription");
        RemoveReg(@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription", "EnableInvocationHeader", "PowerShell Transcription Headers");
        RemoveReg(SmbServerParamsKey, "AuditSmb1Access", "SMB1 Audit Logging");
        RemoveReg(@"SOFTWARE\Policies\Microsoft\Windows\Installer", "Logging", "MSI Installer Verbose Logging");
        RemoveReg(@"SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting", "LoggingDisabled", "WER Logging Override");
        RemoveReg(@"SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0", "AuditReceivingNTLMTraffic", "NTLM Incoming Audit (8004)");
        RemoveReg(@"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters", "AuditNTLMInDomain", "DC Domain NTLM Audit");
        RemoveReg(@"SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics", "16 LDAP Interface Events", "DC LDAP Unsigned Bind Logging");
        RemoveReg(@"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services", "fEnableLogging", "RDP Policy Logging");

        // Also remove Defender telemetry policy overrides & all 19 ASR policy rules (WinDefend Real-Time stays ON!)
        RemoveReg(DefenderSpynetKey, "SpynetReporting", "Defender Spynet Policy");
        RemoveReg(DefenderSpynetKey, "SubmitSamplesConsent", "Defender Sample Consent Policy");
        RemoveReg(DefenderRootPolicy, "PUAProtection", "Defender PUA Policy");
        RemoveReg(DefenderNetProtKey, "EnableNetworkProtection", "Defender Network Protection Policy");
        foreach (var (id, name) in AsrRules)
            RemoveReg(DefenderAsrKey, id, $"ASR Policy ({name})");

        // Reset Firewall logging safely to Windows defaults (disabled, 4 MB)
        var r1 = RunSystemTool("netsh.exe", ["advfirewall", "set", "allprofiles", "logging", "droppedconnections", "disable"]);
        var r2 = RunSystemTool("netsh.exe", ["advfirewall", "set", "allprofiles", "logging", "allowedconnections", "disable"]);
        var r3 = RunSystemTool("netsh.exe", ["advfirewall", "set", "allprofiles", "logging", "maxfilesize", "4096"]);
        var fwOk = r1.ExitCode == 0 && r2.ExitCode == 0 && r3.ExitCode == 0;
        emit("FirewallRevert", "All Profiles Logging", fwOk ? "OK" : "FAILED", fwOk ? "Reset to Windows default (off, 4096 KB)." : $"{r1.Output} {r2.Output}".Trim());

        if (uninstallSysmonRequested)
        {
            UninstallOrDisableSysmon(emit);
        }
    }

    private void UninstallOrDisableSysmon(Action<string, string, string, string> emit)
    {
        var svcName = GetExistingSysmonServiceName();
        if (svcName is null)
        {
            TryDelete(SysmonMarkerPath);
            emit("SysmonRollback", "Sysmon Sensor", "ALREADY_OK", "Not installed.");
            return;
        }

        // Disable Operational channel first
        try
        {
            using var cfg = new EventLogConfiguration("Microsoft-Windows-Sysmon/Operational");
            cfg.IsEnabled = false;
            cfg.SaveChanges();
            emit("SysmonRollback", "Microsoft-Windows-Sysmon/Operational", "OK", "Disabled channel.");
        }
        catch { }

        // Locate verified Sysmon binary (WLMM copy first, then installed ImagePath, then PATH)
        var candidates = new List<string>
        {
            Path.Combine(_state.DataRoot, "Sysmon", GetArchSysmonExeName()),
            Path.Combine(_state.DataRoot, "Sysmon", "Sysmon64.exe"),
            Path.Combine(_state.DataRoot, "Sysmon", "Sysmon.exe")
        };
        try
        {
            using var sk = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{svcName}", false);
            var img = sk?.GetValue("ImagePath")?.ToString()?.Trim().Trim('"');
            if (!string.IsNullOrWhiteSpace(img))
            {
                var expanded = Environment.ExpandEnvironmentVariables(img);
                candidates.Insert(0, expanded);
            }
        }
        catch { }

        var exe = candidates.FirstOrDefault(File.Exists);
        if (exe is not null)
        {
            var (code, outText) = RunBinary(exe, ["-u", "force"], timeoutMs: 45000);
            if (code == 0 || GetExistingSysmonServiceName() is null)
            {
                TryDelete(SysmonMarkerPath);
                emit("SysmonRollback", $"Uninstalled {svcName}", "OK", $"{Path.GetFileName(exe)} -u force");
                return;
            }
            emit("SysmonRollback", $"Uninstall {svcName} ({exe})", "FAILED", $"ExitCode={code}: {outText}");
        }

        // Fallback if Sysmon executable was deleted externally: stop & disable service cleanly
        var stopRes = RunSystemTool("sc.exe", ["stop", svcName]);
        var disRes = RunSystemTool("sc.exe", ["config", svcName, "start=", "disabled"]);
        emit("SysmonRollback", $"Fallback Stop/Disable {svcName}", (stopRes.ExitCode == 0 || disRes.ExitCode == 0) ? "OK" : "FAILED",
            "Sysmon binary not found on disk — stopped/disabled service. Run Sysmon64.exe -u force manually to remove driver.");
    }

    private static void ConfigureSingleChannel(string chName, long targetSize, EventLogMode targetMode, string mode, Action<string, string, string, string> emit)
    {
        try
        {
            using var cfg = new EventLogConfiguration(chName);
            if (mode == "DryRun")
            {
                var isOk = cfg.IsEnabled && cfg.MaximumSizeInBytes >= targetSize && cfg.LogMode == targetMode;
                emit("Channels", chName, isOk ? "ALREADY_OK" : "SKIPPED",
                    $"Current: enabled={cfg.IsEnabled}, max={cfg.MaximumSizeInBytes / 1048576}MB, mode={cfg.LogMode} -> Target: {targetSize / 1048576}MB {targetMode}");
            }
            else
            {
                cfg.IsEnabled = true;
                if (cfg.MaximumSizeInBytes < targetSize) cfg.MaximumSizeInBytes = targetSize;
                try { cfg.LogMode = targetMode; } catch { }
                cfg.SaveChanges();
                emit("Channels", chName, "OK", $"Enabled, max={cfg.MaximumSizeInBytes / 1048576}MB, mode={cfg.LogMode}");
            }
        }
        catch (Exception ex) { emit("Channels", chName, mode == "DryRun" ? "SKIPPED" : "FAILED", ex.Message); }
    }

    private static void ReportLsaPplStatus(Action<string, string, string, string> emit)
    {
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Lsa", false);
            var ppl = k?.GetValue("RunAsPPL");
            emit("LSASS", "RunAsPPL Protection Check", Equals(ppl, 1) ? "ALREADY_OK" : "INFO",
                Equals(ppl, 1) ? "LSASS Protected Process Light is enabled." : "Not enabled (read-only check; requires reboot if changed via policy).");
        }
        catch { }
    }

    private static void ApplyOrCheckRegDword(string mode, string section, string item, string subKey, string valueName, int target, string detail, Action<string, string, string, string> emit)
    {
        if (mode == "DryRun")
        {
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(subKey, false);
                var val = k?.GetValue(valueName);
                var ok = val is not null && Convert.ToInt32(val) == target;
                emit(section, item, ok ? "ALREADY_OK" : "SKIPPED", $"Current={val ?? "unset"}, Target={target}");
            }
            catch (Exception ex) { emit(section, item, "SKIPPED", ex.Message); }
            return;
        }
        try
        {
            using var k = Registry.LocalMachine.CreateSubKey(subKey, true);
            k.SetValue(valueName, target, RegistryValueKind.DWord);
            emit(section, item, "OK", detail);
        }
        catch (Exception ex) { emit(section, item, "FAILED", ex.Message); }
    }

    private static void ApplyOrCheckRegString(string mode, string section, string item, string subKey, string valueName, string target, string detail, Action<string, string, string, string> emit)
    {
        if (mode == "DryRun")
        {
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(subKey, false);
                var val = k?.GetValue(valueName)?.ToString();
                var ok = string.Equals(val, target, StringComparison.OrdinalIgnoreCase);
                emit(section, item, ok ? "ALREADY_OK" : "SKIPPED", $"Current={val ?? "unset"}, Target={target}");
            }
            catch (Exception ex) { emit(section, item, "SKIPPED", ex.Message); }
            return;
        }
        try
        {
            using var k = Registry.LocalMachine.CreateSubKey(subKey, true);
            k.SetValue(valueName, target, RegistryValueKind.String);
            emit(section, item, "OK", detail);
        }
        catch (Exception ex) { emit(section, item, "FAILED", ex.Message); }
    }

    private static void ApplyOrCheckPowerShellForensics(string mode, string trDir, Action<string, string, string, string> emit)
    {
        const string psBase = @"SOFTWARE\Policies\Microsoft\Windows\PowerShell";
        if (mode == "DryRun")
        {
            try
            {
                var sbl = Registry.LocalMachine.OpenSubKey(psBase + @"\ScriptBlockLogging")?.GetValue("EnableScriptBlockLogging");
                var mod = Registry.LocalMachine.OpenSubKey(psBase + @"\ModuleLogging")?.GetValue("EnableModuleLogging");
                var modAll = Registry.LocalMachine.OpenSubKey(psBase + @"\ModuleLogging\ModuleNames")?.GetValue("*");
                var tr = Registry.LocalMachine.OpenSubKey(psBase + @"\Transcription")?.GetValue("EnableTranscripting");
                var ok = Equals(sbl, 1) && Equals(mod, 1) && string.Equals(modAll?.ToString(), "*") && Equals(tr, 1);
                emit("PowerShell", "Forensic Logging (SBL/Module*/Transcript)", ok ? "ALREADY_OK" : "SKIPPED",
                    $"SBL={sbl ?? "unset"}, Mod={mod ?? "unset"}, ModNames*={modAll ?? "unset"}, Tr={tr ?? "unset"}");
            }
            catch (Exception ex) { emit("PowerShell", "Forensic Logging", "SKIPPED", ex.Message); }
            return;
        }

        try
        {
            using (var k = Registry.LocalMachine.CreateSubKey(psBase + @"\ScriptBlockLogging", true))
            {
                k.SetValue("EnableScriptBlockLogging", 1, RegistryValueKind.DWord);
                k.SetValue("EnableScriptBlockInvocationLogging", 1, RegistryValueKind.DWord);
            }
            using (var k = Registry.LocalMachine.CreateSubKey(psBase + @"\ModuleLogging", true))
                k.SetValue("EnableModuleLogging", 1, RegistryValueKind.DWord);
            using (var k = Registry.LocalMachine.CreateSubKey(psBase + @"\ModuleLogging\ModuleNames", true))
                k.SetValue("*", "*", RegistryValueKind.String);
            using (var k = Registry.LocalMachine.CreateSubKey(psBase + @"\Transcription", true))
            {
                k.SetValue("EnableTranscripting", 1, RegistryValueKind.DWord);
                k.SetValue("EnableInvocationHeader", 1, RegistryValueKind.DWord);
                k.SetValue("OutputDirectory", trDir, RegistryValueKind.String);
            }

            var di = Directory.CreateDirectory(trDir);
            var sec = di.GetAccessControl();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (FileSystemAccessRule oldRule in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                sec.RemoveAccessRule(oldRule);
            var sysSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var admSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            sec.AddAccessRule(new FileSystemAccessRule(sysSid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(admSid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            di.SetAccessControl(sec);

            emit("PowerShell", "Forensic Logging & Hardened ACL", "OK", $"Locked strictly to SYSTEM & Administrators at {trDir}");
        }
        catch (Exception ex) { emit("PowerShell", "Forensic Logging", "FAILED", ex.Message); }
    }

    private static void ApplyOrCheckDefenderPolicies(string mode, string asrAction, int sampleConsent, Action<string, string, string, string> emit)
    {
        bool defenderInstalled = false;
        try
        {
            using var svcKey = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\WinDefend", false);
            defenderInstalled = svcKey is not null;
        }
        catch { }

        if (!defenderInstalled)
        {
            emit("Defender", "Microsoft Defender Feature", "NOT_AVAILABLE", "WinDefend service not installed on this Windows Server / edition (3rd-party EDR may be active).");
            return;
        }

        var isBlock = string.Equals(asrAction, "Enabled", StringComparison.OrdinalIgnoreCase);
        var asrVal = isBlock ? "1" : "2"; // 2 = AuditMode, 1 = Block
        var netProtVal = isBlock ? 1 : 2; // 2 = AuditMode, 1 = Block

        // Report Tamper Protection status honestly
        try
        {
            using var feat = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Features", false);
            var tp = feat?.GetValue("TamperProtection");
            emit("Defender", "Tamper Protection Status", "INFO",
                Equals(tp, 5) || Equals(tp, 1) ? "Tamper Protection is ON (policy keys respected where allowed by Windows)." : $"TamperProtection={tp ?? "unknown"}");
        }
        catch { }

        if (mode == "DryRun")
        {
            var count = 0;
            try
            {
                using var k = Registry.LocalMachine.OpenSubKey(DefenderAsrKey, false);
                if (k is not null) count = k.GetValueNames().Length;
            }
            catch { }
            emit("Defender", $"{AsrRules.Length} ASR Rules + Spynet + PUA + NetworkProt", count >= 15 ? "ALREADY_OK" : "SKIPPED",
                $"ASR policies configured: {count}/{AsrRules.Length} (target mode={asrAction})");
            return;
        }

        ApplyOrCheckRegDword(mode, "Defender", "SpynetReporting (Advanced)", DefenderSpynetKey, "SpynetReporting", 2, "Cloud-delivered protection telemetry.", emit);
        ApplyOrCheckRegDword(mode, "Defender", "SubmitSamplesConsent (DLP)", DefenderSpynetKey, "SubmitSamplesConsent", Math.Clamp(sampleConsent, 0, 2), $"SampleConsent={sampleConsent}", emit);
        ApplyOrCheckRegDword(mode, "Defender", "PUAProtection", DefenderRootPolicy, "PUAProtection", 1, "Potentially Unwanted App protection enabled.", emit);
        ApplyOrCheckRegDword(mode, "Defender", $"NetworkProtection ({asrAction})", DefenderNetProtKey, "EnableNetworkProtection", netProtVal, $"Network Protection set to {asrAction}.", emit);

        foreach (var (id, name) in AsrRules)
        {
            try
            {
                using var k = Registry.LocalMachine.CreateSubKey(DefenderAsrKey, true);
                k.SetValue(id, asrVal, RegistryValueKind.String);
                emit("ASR", $"{name} ({id})", "OK", $"Action={asrAction}");
            }
            catch (Exception ex) { emit("ASR", id, "SKIPPED", ex.Message); }
        }
    }

    private static object ParseFirewallLogging(string netshOutput)
    {
        // Primary: 100% locale-independent Windows Registry read (works on German, French, Japanese, Arabic, etc.)
        try
        {
            var regDropped = false;
            var regAllowed = false;
            var regMaxKb = 0;
            var anyReg = false;
            foreach (var profile in new[] { "DomainProfile", "StandardProfile", "PublicProfile" })
            {
                using var k = Registry.LocalMachine.OpenSubKey(
                    $@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{profile}\Logging", false);
                if (k is null) continue;
                anyReg = true;
                if (k.GetValue("LogDroppedPackets") is int ld && ld == 1) regDropped = true;
                if (k.GetValue("LogSuccessfulConnections") is int la && la == 1) regAllowed = true;
                if (k.GetValue("LogFileSize") is int sz && sz > regMaxKb) regMaxKb = sz;
            }
            if (anyReg)
                return new { dropped = regDropped, allowed = regAllowed, maxFileSizeKb = regMaxKb > 0 ? regMaxKb : 4096 };
        }
        catch { }

        // Fallback: parse netsh output (multi-language enable tokens)
        var dropped = false;
        var allowed = false;
        var maxKb = 4096;
        foreach (var raw in netshOutput.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            if (line.StartsWith("LogDroppedConnections", StringComparison.OrdinalIgnoreCase))
                dropped = ContainsEnabledToken(line);
            else if (line.StartsWith("LogAllowedConnections", StringComparison.OrdinalIgnoreCase))
                allowed = ContainsEnabledToken(line);
            else if (line.StartsWith("MaxFileSize", StringComparison.OrdinalIgnoreCase))
            {
                var digits = new string(line.Where(char.IsDigit).ToArray());
                if (int.TryParse(digits, out var kb)) maxKb = kb;
            }
        }
        return new { dropped, allowed, maxFileSizeKb = maxKb };
    }

    private static bool ContainsEnabledToken(string line) =>
        line.Contains("Enable", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("Aktiv", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("Activ", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("Habilit", StringComparison.OrdinalIgnoreCase) ||
        line.Contains("有効", StringComparison.Ordinal) ||
        line.Contains("启用", StringComparison.Ordinal) ||
        line.Contains("사용", StringComparison.Ordinal) ||
        line.Contains("Включ", StringComparison.OrdinalIgnoreCase);

    private static bool IsServiceRunningOutput(int exitCode, string text)
    {
        if (exitCode != 0 || string.IsNullOrEmpty(text)) return false;
        if (text.Contains("RUNNING", StringComparison.OrdinalIgnoreCase)) return true;
        // Locale-independent sc.exe STATE numeric check: ": 4 " (SERVICE_RUNNING)
        foreach (var line in text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (line.Contains(": 4 ", StringComparison.Ordinal) || line.TrimEnd().EndsWith(": 4", StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AuditPolicyInformation
    {
        public Guid AuditSubCategoryGuid;
        public uint AuditingInformation;
        public Guid AuditCategoryGuid;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AuditQuerySystemPolicy(
        [In] Guid[] pSubCategoryGuids,
        uint dwPolicyCount,
        out IntPtr ppAuditPolicy);

    [DllImport("advapi32.dll")]
    private static extern void AuditFree(IntPtr buffer);

    private static bool TryQueryAuditSubcategoryGuid(string guidStr, out bool success, out bool failure)
    {
        success = failure = false;
        if (!Guid.TryParse(guidStr, out var guid)) return false;
        IntPtr ptr = IntPtr.Zero;
        try
        {
            Guid[] arr = [guid];
            if (!AuditQuerySystemPolicy(arr, 1, out ptr) || ptr == IntPtr.Zero)
                return false;
            var info = Marshal.PtrToStructure<AuditPolicyInformation>(ptr);
            success = (info.AuditingInformation & 0x1u) != 0;
            failure = (info.AuditingInformation & 0x2u) != 0;
            return true;
        }
        catch { return false; }
        finally
        {
            if (ptr != IntPtr.Zero) AuditFree(ptr);
        }
    }

    private static bool MatchesAuditToken(string csvOutput, bool isSuccess)
    {
        if (isSuccess)
            return csvOutput.Contains("Success", StringComparison.OrdinalIgnoreCase) ||
                   csvOutput.Contains("Erfolg", StringComparison.OrdinalIgnoreCase) ||
                   csvOutput.Contains("Succès", StringComparison.OrdinalIgnoreCase) ||
                   csvOutput.Contains("Aciertos", StringComparison.OrdinalIgnoreCase) ||
                   csvOutput.Contains("Êxito", StringComparison.OrdinalIgnoreCase) ||
                   csvOutput.Contains("成功", StringComparison.Ordinal) ||
                   csvOutput.Contains("성공", StringComparison.Ordinal) ||
                   csvOutput.Contains("Успех", StringComparison.OrdinalIgnoreCase) ||
                   csvOutput.Contains("نجاح", StringComparison.Ordinal);
        return csvOutput.Contains("Failure", StringComparison.OrdinalIgnoreCase) ||
               csvOutput.Contains("Fehler", StringComparison.OrdinalIgnoreCase) ||
               csvOutput.Contains("Échec", StringComparison.OrdinalIgnoreCase) ||
               csvOutput.Contains("Errores", StringComparison.OrdinalIgnoreCase) ||
               csvOutput.Contains("Falha", StringComparison.OrdinalIgnoreCase) ||
               csvOutput.Contains("失敗", StringComparison.Ordinal) ||
               csvOutput.Contains("失败", StringComparison.Ordinal) ||
               csvOutput.Contains("실패", StringComparison.Ordinal) ||
               csvOutput.Contains("Отказ", StringComparison.OrdinalIgnoreCase) ||
               csvOutput.Contains("فشل", StringComparison.Ordinal);
    }

    private static object QueryServiceSnapshot(string svcName)
    {
        var existed = false;
        var startType = "3";
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{svcName}", false);
            if (k is not null)
            {
                existed = true;
                startType = k.GetValue("Start")?.ToString() ?? "3";
            }
        }
        catch { }
        var (code, text) = RunSystemTool("sc.exe", ["query", svcName]);
        var running = IsServiceRunningOutput(code, text);
        return new { name = svcName, existed, startType, running };
    }

    private static void CheckOrStartService(string mode, string section, string svcName, bool startIfApply, Action<string, string, string, string> emit, string note)
    {
        var (code, outText) = RunSystemTool("sc.exe", ["query", svcName]);
        var running = IsServiceRunningOutput(code, outText);
        if (mode == "DryRun" || !startIfApply)
        {
            emit(section, svcName, running ? "ALREADY_OK" : "SKIPPED", running ? "Running" : note);
            return;
        }
        if (running) { emit(section, svcName, "ALREADY_OK", note); return; }
        RunSystemTool("sc.exe", ["config", svcName, "start=", "auto"]);
        var startRes = RunSystemTool("sc.exe", ["start", svcName]);
        emit(section, svcName, startRes.ExitCode == 0 ? "OK" : "SKIPPED", startRes.ExitCode == 0 ? note : startRes.Output);
    }

    private static string? GetExistingSysmonServiceName()
    {
        foreach (var n in new[] { "Sysmon64", "Sysmon", "Sysmon64a" })
        {
            var (code, _) = RunSystemTool("sc.exe", ["query", n]);
            if (code == 0) return n;
        }
        return null;
    }

    private static string GetArchSysmonExeName() => RuntimeInformation.OSArchitecture switch
    {
        Architecture.Arm64 => "Sysmon64a.exe",
        Architecture.X64 => "Sysmon64.exe",
        _ => "Sysmon.exe"
    };

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }

    private static (int ExitCode, string Output) RunSystemTool(string exe, string[] args) => RunBinary(exe, args, 15000);

    private static (int ExitCode, string Output) RunBinary(string exe, string[] args, int timeoutMs)
    {
        try
        {
            var psi = new ProcessStartInfo(exe)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var proc = Process.Start(psi);
            if (proc is null) return (-1, $"Failed to start {exe}");
            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();
            using var timeoutCts = new CancellationTokenSource(timeoutMs);
            try { proc.WaitForExitAsync(timeoutCts.Token).GetAwaiter().GetResult(); }
            catch (OperationCanceledException)
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return (-1, $"{exe} timed out after {timeoutMs / 1000}s.");
            }
            try { Task.WaitAll([stdoutTask, stderrTask], 2000); } catch { }
            var stdout = stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result : "";
            var stderr = stderrTask.IsCompletedSuccessfully ? stderrTask.Result : "";
            return (proc.ExitCode, $"{stdout}\n{stderr}".Trim());
        }
        catch (Exception ex) { return (-1, ex.Message); }
    }
}
