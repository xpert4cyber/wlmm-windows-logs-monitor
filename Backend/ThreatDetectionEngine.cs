using System.Collections.Concurrent;
using System.Text.RegularExpressions;

namespace Wlm.Backend;

public sealed partial class ThreatDetectionEngine
{
    private const int MaxTrackerKeys = 4096;

    private readonly ConcurrentDictionary<string, List<DateTimeOffset>> _bruteForceTracker = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, List<(DateTimeOffset Ts, string User)>> _sprayTracker = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _recentBruteForceSource = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, List<DateTimeOffset>> _ransomwareTracker = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, bool> _ruleStates = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, ThreatRuleDefinition> _ruleById;
    public TrackingDbService? TrackingDb { get; set; }
    public ThreatIntelCorpusService? Corpus { get; set; }

    // ─── COMPILED ZERO-OVERHEAD REGEX LIBRARY (.NET GeneratedRegex) ─────────────────────────────
    [GeneratedRegex(@"(?:\\temp\\|\\appdata\\local\\temp\\|\\users\\public\\|\\downloads\\|\\windows\\temp\\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WritablePathRegex();

    [GeneratedRegex(@"(-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{16,}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PsEncodedRegex();

    [GeneratedRegex(@"(invoke-expression|\biex\b|downloadstring|downloadfile|invoke-webrequest|net\.webclient|frombase64string|bypass|hidden\s+-e)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PsSuspiciousRegex();

    [GeneratedRegex(@"(vssadmin\s+delete\s+shadows|vssadmin\s+resize\s+shadowstorage.*maxsize=|wbadmin\s+delete\s+(catalog|systemstatebackup)|bcdedit.*/set.*recoveryenabled\s+no)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RansomRecoveryRegex();

    [GeneratedRegex(@"(certutil.*(-urlcache|-decode)|bitsadmin.*/transfer|mshta\s+http|regsvr32.*/s.*/u.*scrobj|rundll32.*javascript|wmic.*process\s+call\s+create)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LolbinAbuseRegex();

    [GeneratedRegex(@"(mimikatz|sekurlsa|lsass\.dmp|procdump.*lsass|comsvcs\.dll.*minidump|ntds\.dit|sam\s+save|reg\s+save\s+hklm\\sam)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CredDumpRegex();

    [GeneratedRegex(@"(\.\./\.\./|\.\.\\\.\.\\|union\s+select|<script>|cmd\.exe\?/|/etc/passwd|xp_cmdshell)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WebAttackRegex();

    [GeneratedRegex(@"(winword|excel|powerpnt|outlook|onenote|visio|msaccess).*?(cmd\.exe|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex OfficeSpawnRegex();

    [GeneratedRegex(@"(acrord32|acrobat|foxit|chrome|msedge|firefox|brave|7z|winrar|winzip).*?(cmd\.exe|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BrowserPdfSpawnRegex();

    [GeneratedRegex(@"powershell(?:\.exe)?\s+.*(?:-v(?:ersion)?\s+2(\.0)?\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PsDowngradeRegex();

    [GeneratedRegex(@"(amsiscanbuffer|amsiinitfailed|amsiutils|amsi\.dll.*patch|set-itemproperty.*amsi)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AmsiBypassRegex();

    [GeneratedRegex(@"(etweventwrite|nttraceevent|fulllanguage|constrain.*languagemode|__pslockdownpolicy)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EtwClmTamperRegex();

    [GeneratedRegex(@"\b(wscript|cscript)(?:\.exe)?\b.*\.(vbs|vbe|js|jse|wsf|wsh)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ScriptHostRegex();

    [GeneratedRegex(@"\bmshta(?:\.exe)?\b.*(https?://|vbscript:|javascript:|\.hta\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MshtaRegex();

    [GeneratedRegex(@"\bmsiexec(?:\.exe)?\b.*(/(?:i|package)\s+(https?://|\\\\))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MsiexecRemoteRegex();

    [GeneratedRegex(@"\b(installutil|msbuild|csc|regasm|regsvcs)(?:\.exe)?\b.*(\.csproj|\.xml|\.cs|\.dll|/logfile=|\s-t:)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DotNetLolbinRegex();

    [GeneratedRegex(@"\b(forfiles|pcalua|hh|cmstp|mavinject|control)(?:\.exe)?\b.*(/c\s+|/m\s+|-a\s+|/s\s+|/injectrunning|\.chm|\.inf)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ProxyExecLolbinRegex();

    [GeneratedRegex(@"\b(curl|wget)(?:\.exe)?\b.*(https?://|-o\s|--output)|invoke-restmethod|start-bitstransfer\s+-source", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex IngressDownloadRegex();

    [GeneratedRegex(@"\bcmd(?:\.exe)?\b.*(/[ck]\s+).*(\^[^\s]{1,2}\^|echo\s+.*>\s*.*\.ps1|\bpowershell\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CmdObfuscationRegex();

    [GeneratedRegex(@"\bwmic(?:\.exe)?\b.*(/node:|shadowcopy|process\s+call\s+create|os\s+get)|invoke-wmimethod|invoke-cimmethod", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WmicExecRegex();

    [GeneratedRegex(@"\b(python|python3|node|ruby|perl)(?:\.exe)?\b.*(\s-c\s|\s-e\s).*(socket|subprocess|child_process|urllib|requests|http|exec|eval)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex InterpreterOneLinerRegex();

    [GeneratedRegex(@"\b(wsl|bash)(?:\.exe)?\b.*(\s-e\s|\s-c\s|--exec|curl\s+|wget\s+|nc\s+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WslExecRegex();

    [GeneratedRegex(@"(\\currentversion\\run\b|\\currentversion\\runonce\b|\\policies\\explorer\\run\b|\\shell folders\\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RunKeyPersistRegex();

    [GeneratedRegex(@"(\\winlogon\\shell\b|\\winlogon\\userinit\b|\\winlogon\\notify\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WinlogonHijackRegex();

    [GeneratedRegex(@"(image file execution options|silentprocessexit).*?(debugger|monitorprocess)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex IfeoHijackRegex();

    [GeneratedRegex(@"(appinit_dlls|hkcu\\software\\classes\\clsid\\.*\\inprocserver32)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AppInitComRegex();

    [GeneratedRegex(@"\\start menu\\programs\\startup\\", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex StartupFolderRegex();

    [GeneratedRegex(@"((sethc\.exe|utilman\.exe|osk\.exe|narrator\.exe|magnify\.exe).*(cmd\.exe|powershell|debugger|copy|replace|icacls|takeown)|(copy|replace|icacls|takeown|mklink).*(sethc\.exe|utilman\.exe|osk\.exe|narrator\.exe|magnify\.exe))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AccessibilityBackdoorRegex();

    [GeneratedRegex(@"\bschtasks(?:\.exe)?\b.*/create\b.*(/ru\s+system|/sc\s+(onstart|onlogon|minute)|powershell|cmd\.exe|wscript|mshta|regsvr32)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SchtasksCreateRegex();

    [GeneratedRegex(@"\bsc(?:\.exe)?\b\s+config\s+.*binpath=", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ServiceBinPathRegex();

    [GeneratedRegex(@"\bnetsh(?:\.exe)?\b.*add\s+helper\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NetshHelperRegex();

    [GeneratedRegex(@"(microsoft\.powershell_profile\.ps1|\\windowspowershell\\profile\.ps1)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PsProfileRegex();

    [GeneratedRegex(@"\\control\\print\\monitors\\", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PrintMonitorRegex();

    [GeneratedRegex(@"\b(fodhelper|eventvwr|sdclt|computerdefaults|slui)(?:\.exe)?\b|ms-settings\\shell\\open\\command", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex UacBypassRegex();

    [GeneratedRegex(@"(printspoofer|godpotato|juicypotato|rottenpotato|sweetpotato|roguepotato|badpotato|seimpersonateprivilege)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PotatoEscRegex();

    [GeneratedRegex(@"\b(iqvw64e|dbutil_2_3|gdrv|capcom|rtcore64|procexp152|kprocesshacker|zemana|asrdrv104|mhyprot2)\.sys\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ByovdDriverRegex();

    [GeneratedRegex(@"(wevtutil(?:\.exe)?\s+cl\b|clear-eventlog|remove-eventlog|disable-eventlog)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LogClearCmdRegex();

    [GeneratedRegex(@"(add-mppreference\s+.*exclusion|set-mppreference\s+.*exclusion|\\windows defender\\exclusions\\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DefenderExclusionRegex();

    [GeneratedRegex(@"(disablebehaviormonitoring|disableioavprotection|disablescriptscanning|disablerealtimemonitoring|submitsamplesconsent\s+0|spynetreporting\s+0)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DefenderDisableCmdRegex();

    [GeneratedRegex(@"(netsh\s+advfirewall\s+set\s+(allprofiles|domainprofile|privateprofile|publicprofile)\s+state\s+off|set-netfirewallprofile.*-enabled\s+false)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex FirewallOffRegex();

    [GeneratedRegex(@"(attrib(?:\.exe)?\s+.*(\+h|\+s).*\.(exe|dll|ps1|bat|vbs|hta)|bcdedit.*safeboot)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HiddenSafebootRegex();

    [GeneratedRegex(@"(fsutil(?:\.exe)?\s+usn\s+deletejournal|del\s+.*\\prefetch\\|remove-item\s+.*\\prefetch\\|sru.*\.dat.*delete)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AntiForensicsRegex();

    [GeneratedRegex(@"(virtualallocex|writeprocessmemory|ntcreatethreadex|reflectiveloader|sharpsploit|cobaltstrike|donutloader|invoke-shellcode|invoke-mimikatz)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex InjectionApiRegex();

    [GeneratedRegex(@"(historysavestyle\s+savenothing|consolehost_history\.txt.*(remove|del|clear))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PsHistoryTamperRegex();

    [GeneratedRegex(@"(rubeus|kerberos::golden|kerberos::ptt|kerberos::silver|golden\s+ticket|silver\s+ticket)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex KerbForgeryRegex();

    [GeneratedRegex(@"(vaultcmd|cmdkey\s+/list|sharpdpapi|dpapi::|protecteddata::unprotect|windows vault)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex VaultDpapiRegex();

    [GeneratedRegex(@"(\\google\\chrome\\user data\\.*(login data|local state|web data)|\\mozilla\\firefox\\profiles\\.*(key4\.db|logins\.json)|\\microsoft\\edge\\user data\\.*login data)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BrowserCredRegex();

    [GeneratedRegex(@"(unattend\.xml|sysprep\.inf|groups\.xml|\bcpassword\b|findstr\s+.*(/si|/s).*passw)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CredFileHuntRegex();

    [GeneratedRegex(@"(lsadump::dcsync|1131f6aa-9c07-11d1-f79f-00c04fc2dcd2|1131f6ad-9c07-11d1-f79f-00c04fc2dcd2)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DcsyncRegex();

    [GeneratedRegex(@"\b(responder|inveigh|ntlmrelayx|petitpotam|coercer|mitm6)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NtlmRelayRegex();

    [GeneratedRegex(@"(getasynckeystate|setwindowshookex|get-clipboard|invoke-screenshot|keylogger)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex KeylogScreenRegex();

    [GeneratedRegex(@"\b(sharphound|bloodhound|get-netdomain|get-domainuser|get-domaincomputer|nltest\s+/dclist|dsquery|adfind)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AdEnumRegex();

    [GeneratedRegex(@"\b(nmap|masscan|rustscan)\b|arp\s+-a|net\s+view\b|net\s+localgroup\s+administrators|whoami\s+/all", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NetReconRegex();

    [GeneratedRegex(@"\b(psexesvc|psexec|paexec|remcom|wmiexec|smbexec|atexec|dcomexec|winexe)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PsexecLateralRegex();

    [GeneratedRegex(@"(msagent_[0-9a-f]+|msse-\d+-server|postex_[0-9a-f]+|status_\d+|\\psexec|\\winexesvc)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex C2PipeRegex();

    [GeneratedRegex(@"\b(tscon|mstsc(?:\.exe)?\s+/shadow|netsh\s+interface\s+portproxy\s+add)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RdpShadowPortProxyRegex();

    [GeneratedRegex(@"(mmc20\.application|shellwindows|shellbrowserwindow|9ba05972-f6a8-11cf-a442-00a0c90a8f39|createinstance.*excel\.application)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DcomLateralRegex();

    [GeneratedRegex(@"(wsman:\\localhost\\client\\trustedhosts|winrm\s+quickconfig|enable-psremoting)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WinrmTamperRegex();

    [GeneratedRegex(@"(tasklist\s+/svc|sc\s+query\s+windefend|fltmc(\.exe)?|get-mpcomputerstatus|wmic\s+.*antivirusproduct)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AvEnumRegex();

    [GeneratedRegex(@"(schtasks(?:\.exe)?\s+.*(/create\s+/s\s+|/s\s+\S+\s+/create)|\bsc(?:\.exe)?\s+\\\\\S+\s+(create|config|start))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RemoteSvcTaskRegex();

    [GeneratedRegex(@"(\brobocopy\b.*(/s|/e|/mir).*\\\\|\b7z(?:\.exe)?\s+a\s+.*-p|compress-archive.*(\\temp\\|\\public\\|\\\\))", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DataStagingRegex();

    [GeneratedRegex(@"(\.onion\b|ngrok\.(io|app)|trycloudflare\.com|pastebin\.com|raw\.githubusercontent\.com|discord\.com/api/webhooks|api\.telegram\.org)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SuspiciousDnsRegex();

    [GeneratedRegex(@"\b(nc|ncat|netcat|socat|powercat|meterpreter|chisel|ligolo|frpc|sliver|cobaltbeacon)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ReverseShellC2Regex();

    [GeneratedRegex(@"\b(anydesk|teamviewer|rustdesk|screenconnect|splashtop|atera|meshagent|tacticalrmm|cloudflared|ngrok)(?:\.exe)?\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RmmToolRegex();

    [GeneratedRegex(@"\b(rclone|megasync|azcopy|gsutil|winscp|pscp)(?:\.exe)?\b|aws\s+s3\s+cp\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CloudExfilRegex();

    [GeneratedRegex(@"\b(tor|proxychains|gost)(?:\.exe)?\b|\bplink(?:\.exe)?\s+.*-R\s|\bssh(?:\.exe)?\s+.*-[DR]\s", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ProxyTunnelRegex();

    [GeneratedRegex(@"(discord\.com/api/webhooks|api\.telegram\.org/bot|pastebin\.com/api|transfer\.sh|anonfiles|file\.io)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WebhookExfilRegex();

    [GeneratedRegex(@"\\drivers\\etc\\hosts\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex HostsFileRegex();

    [GeneratedRegex(@"\bDROP\s+(TCP|UDP)\b.*\s(445|3389|5985|5986|4444|1337|6667|1433|3306)\s", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex FirewallHighRiskDropRegex();

    [GeneratedRegex(@"(\.(locked|encrypted|lockbit|akira|blackcat|alphv|conti|ryuk|clop|phobos|djvu|wncry|crypt)\b|readme_restore|decrypt_files|how_to_decrypt)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RansomExtRegex();

    [GeneratedRegex(@"\b(diskshadow|sdelete|cipher\s+/w:|wbadmin\s+delete\s+backup)\b|remove-item\s+-recurse\s+-force\s+c:\\", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DiskWipeRegex();

    [GeneratedRegex(@"(net\s+stop|sc\s+stop|stop-service)\s+['""]?(vss|sql|mssql|msexchange|veeam|backup|sophos|windefend|csagent|sentinelagent)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex RansomSvcStopRegex();

    [GeneratedRegex(@"\b(certipy|certify(?:\.exe)?)\b|esc[1-8]\s+exploit|pkinit", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AdcsAbuseRegex();

    [GeneratedRegex(@"(gpcfilesyspath|msds-allowedtodelegateto|msds-keycredentiallink|shadowcredentials|whisker)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GpoDelegationRegex();

    [GeneratedRegex(@"(\$\{jndi:(ldap|rmi|dns)://|eval\s*\(\s*base64|w3wp\.exe.*?(cmd\.exe|powershell)|\\wwwroot\\.*\.aspx\b)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WebShellLog4jRegex();

    [GeneratedRegex(@"(failed password for|authentication failed|drop\s+table|into\s+outfile|load_file\s*\(|flushall|config\s+set\s+dir|docker\.sock|--privileged)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DbContainerAbuseRegex();

    [GeneratedRegex(@"\\(powershell|pwsh|cmd|mshta|rundll32|regsvr32|certutil|wscript|cscript|msiexec)\.exe$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LolbinProcPathRegex();

    [GeneratedRegex(@"(0x1010|0x1410|0x1438|0x1f3fff|0x1fffff|0x143a)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LsassAccessMaskRegex();

    [GeneratedRegex(@"DestinationPort[=:]\s*(4444|1337|5555|8443|9001|9050|31337)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex C2PortRegex();

    [GeneratedRegex(@"(win\+r|mshta.*#.*clickfix|powershell.*get-clipboard|iex\s*\(\s*gcb\b|verify you are human.*powershell|press.*win.*r.*ctrl.*v)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ClickFixRegex();

    [GeneratedRegex(@"(mfa.*(denied|timeout|fatigue|spam)|push.*notification.*denied|500121|50074|number\s+matching\s+failed)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MfaFatigueRegex();

    [GeneratedRegex(@"(--privileged|/var/run/docker\.sock|nsenter\s+-t\s+1|chroot\s+/host|/mnt/c/windows/system32)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ContainerEscapeRegex();

    [GeneratedRegex(@"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CloudMetadataSsrfRegex();

    [GeneratedRegex(@"\b(?:[a-z0-9]{24,}\.){1,}[a-z0-9-]+\.[a-z]{2,}\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DnsTunnelSubdomainRegex();

    [GeneratedRegex(@"(?:QueryName\s*[=:]\s*|query\s+)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DnsQueryNameRegex();

    [GeneratedRegex(@"(?:ImageLoaded|Driver|Image)\s*[=:]\s*([^\r\n;|""]+\.sys)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DriverFileNameRegex();

    public List<ThreatRuleDefinition> Rules { get; }

    public ThreatDetectionEngine()
    {
        Rules =
        [
            // ── Original Core 25 Rules (WLMM-001 – WLMM-025) ──
            NewRule("WLMM-001", "Audit Log Cleared (Security)", "Critical", "Defense Evasion", "T1070.001", "Security Event Log was cleared (Event ID 1102).", "Investigate actor SID immediately and verify external SIEM copy.", "Event ID 1102"),
            NewRule("WLMM-002", "System/Channel Event Log Cleared", "High", "Defense Evasion", "T1070.001", "Windows Event Log channel was cleared (Event ID 104).", "Check authorizing user and correlate with preceding process events.", "Event ID 104"),
            NewRule("WLMM-003", "Encoded PowerShell Execution", "High", "Execution", "T1059.001", "Detected Base64-encoded PowerShell command invocation.", "Decode the Base64 payload in a sandbox and inspect parent process.", "Regex: -EncodedCommand / -enc"),
            NewRule("WLMM-004", "Suspicious PowerShell ScriptBlock / Cradle", "High", "Execution", "T1059.001", "PowerShell script contains download cradle, IEX, or execution-bypass indicators.", "Review full Event ID 4104 ScriptBlock text and network connections.", "Event 4104 / CmdLine patterns"),
            NewRule("WLMM-005", "Credential Dumping / LSASS Access Attempt", "Critical", "Credential Access", "T1003.001", "Indicators of LSASS, SAM, NTDS, or Mimikatz credential theft.", "Isolate endpoint immediately, rotate credentials, capture memory.", "Sysmon 10 / CmdLine / Reg save"),
            NewRule("WLMM-006", "Shadow Copy / Recovery Destruction (Ransomware)", "Critical", "Impact", "T1490", "Detected vssadmin/wbadmin/bcdedit command disabling backups or recovery.", "Emergency ransomware containment: disconnect host from network.", "LOLBin/Ransomware regex"),
            NewRule("WLMM-007", "LOLBin Abuse (Certutil / Mshta / Regsvr32 / Rundll32)", "High", "Defense Evasion", "T1218", "Signed living-off-the-land binary used for download or proxy execution.", "Inspect parent-child process tree and destination URL/hash.", "Event 4688 / Sysmon 1"),
            NewRule("WLMM-008", "Brute-Force Authentication Spike", "High", "Credential Access", "T1110", "5+ failed logon events (4625) within 2 minutes from the same source.", "Block attacking IP/source, verify MFA, and audit target accounts.", "Event 4625 >= 5 / 2m"),
            NewRule("WLMM-009", "New Windows Service Installed", "Medium", "Persistence", "T1543.003", "A new service was installed in the system (Event 7045 or 4697).", "Validate binary signature, path, and change ticket.", "Event ID 7045 / 4697"),
            NewRule("WLMM-010", "Scheduled Task Created or Modified", "Medium", "Persistence", "T1053.005", "A scheduled task was created/updated (Event 4698 / 4702).", "Inspect task action XML and trigger timing for persistence.", "Event ID 4698 / 4702"),
            NewRule("WLMM-011", "Local Account Created", "Medium", "Persistence", "T1136.001", "New local/domain user account created (Event 4720).", "Confirm authorized provisioning with IAM/IT team.", "Event ID 4720"),
            NewRule("WLMM-012", "Privileged Security Group Modification", "High", "Privilege Escalation", "T1098", "Member added to privileged/security-enabled group (4728/4732/4756).", "Verify approval and check target account permissions.", "Event ID 4728 / 4732 / 4756"),
            NewRule("WLMM-013", "Audit Policy Changed", "High", "Defense Evasion", "T1562.002", "System audit policy was modified (Event 4719).", "Ensure change originated from authorized WLMM/GPO baseline.", "Event ID 4719"),
            NewRule("WLMM-014", "Microsoft Defender Real-Time Disabled / Tampered", "Critical", "Defense Evasion", "T1562.001", "Defender real-time protection disabled or tampered (Event 5001 / 5010 / 5012).", "Immediately re-enable Defender and investigate local admin activity.", "Event ID 5001 / 5010 / 5012"),
            NewRule("WLMM-015", "Malware / Threat Detected by Defender", "Critical", "Execution", "T1204", "Microsoft Defender detected malware or PUA (Event 1116 / 1117).", "Verify quarantine status and perform full offline scan.", "Event ID 1116 / 1117"),
            NewRule("WLMM-016", "Sysmon Driver / Service Unloaded or Stopped", "Critical", "Defense Evasion", "T1562.001", "Sysmon eventing stopped or config altered (Event 4 / 16).", "Verify integrity of telemetry stack and check admin logons.", "Sysmon Event 4 / 16"),
            NewRule("WLMM-017", "Sysmon Process Injection / Remote Thread", "High", "Privilege Escalation", "T1055", "CreateRemoteThread detected across process boundaries (Sysmon Event 8).", "Inspect source/target image paths and digital signatures.", "Sysmon Event ID 8"),
            NewRule("WLMM-018", "Firewall Rule Changed or Dropped Spike", "Medium", "Defense Evasion", "T1562.004", "Windows Firewall rule added/modified/deleted (Event 2004/2005/2006/2033).", "Audit rule ports/direction and authorizing executable.", "Firewall Event 2004-2006/2033"),
            NewRule("WLMM-019", "WMI Permanent Event Subscription", "High", "Persistence", "T1546.003", "WMI consumer/filter binding detected (Sysmon 19/20/21 or WMI Activity 5861).", "Inspect MOF/consumer payload for fileless persistence.", "Event 5861 / Sysmon 19-21"),
            NewRule("WLMM-020", "Web Attack Payload in Third-Party Logs", "High", "Initial Access", "T1190", "HTTP/app log shows SQLi, XSS, path traversal, or WebShell probe.", "Correlate source IP across firewall/WAF logs and patch app.", "Web log regex"),
            NewRule("WLMM-021", "Rapid Critical Error / Crash Burst", "Medium", "Impact", "T1489", "Repeated critical failures or crash events observed in short window.", "Inspect application stability and correlate with security updates.", "High-rate Critical/Error"),
            NewRule("WLMM-022", "Account Lockout Detected", "Medium", "Credential Access", "T1110", "User account was locked out (Event 4740).", "Identify caller computer and rule out credential stuffing.", "Event ID 4740"),
            NewRule("WLMM-023", "Obfuscated / Decoded Hidden Script Payload", "Critical", "Defense Evasion", "T1027", "Base64 UTF-16LE decoded payload, Invoke-Obfuscation signature, or high-entropy script detected.", "Inspect decoded cleartext inside Intelligence Hub immediately.", "Decoder + Shannon Entropy"),
            NewRule("WLMM-024", "Brute-Force Followed by Successful Logon", "Critical", "Initial Access", "T1078", "Successful logon (4624) occurred within 10m of repeated failures (4625) from the same source.", "Assume compromise: terminate session, reset credentials, verify MFA.", "4625 >= 3 -> 4624 / 10m"),
            NewRule("WLMM-025", "Execution From User-Writable Path", "High", "Execution", "T1204.002", "Executable/shell spawned from Temp, AppData\\Local\\Temp, Downloads, or Users\\Public.", "Verify file signature/hash and parent process tree.", "Writable path heuristic"),

            // ── Initial Access & Remote Services (WLMM-026 – WLMM-035) ──
            NewRule("WLMM-026", "External RDP Logon (Type 10)", "High", "Initial Access", "T1078", "Remote Desktop logon (Event 4624 LogonType 10) from a non-local IP address.", "Confirm authorized VPN/bastion access and enforce MFA.", "Event 4624 LogonType=10 + ext IP"),
            NewRule("WLMM-027", "Explicit Credentials Used (RunAs / PtH)", "Medium", "Lateral Movement", "T1078", "Logon attempted using explicit alternate credentials (Event 4648).", "Verify whether administrative RunAs or Pass-the-Hash movement.", "Event ID 4648"),
            NewRule("WLMM-028", "RDP Remote Connection Manager Inbound Auth", "Medium", "Initial Access", "T1021.001", "Inbound RDP user authentication succeeded (TerminalServices-RCM 1149).", "Verify source IP allowlist and unexpected after-hours sessions.", "RCM Event ID 1149"),
            NewRule("WLMM-029", "RDP Session Reconnect / Potential Hijack", "Medium", "Lateral Movement", "T1563.002", "RDP session reconnected (TerminalServices-LSM Event 25).", "Correlate with tscon.exe or privilege escalation activity.", "LSM Event ID 25"),
            NewRule("WLMM-030", "WinRM Remote Shell Session Established", "Medium", "Lateral Movement", "T1021.006", "Inbound Windows Remote Management session initialized (WinRM 6/91/169).", "Verify source host is an authorized management jump box.", "WinRM Event 6 / 91 / 169"),
            NewRule("WLMM-031", "Legacy SMBv1 Protocol Access", "High", "Lateral Movement", "T1021.002", "SMBv1 access detected on server (SMBServer Audit 3000/1009).", "Disable SMBv1 immediately to prevent EternalBlue/relay attacks.", "SMBServer Event 3000 / 1009"),
            NewRule("WLMM-032", "Administrative Share Access (ADMIN$/C$/IPC$)", "Medium", "Lateral Movement", "T1021.002", "Network share access targeted ADMIN$, C$, IPC$, or SYSVOL (5140/5145).", "Verify lateral deployment tool or unauthorized file staging.", "Event 5140 / 5145 + admin share"),
            NewRule("WLMM-033", "OpenSSH Inbound Authentication Event", "Medium", "Initial Access", "T1021.004", "OpenSSH server logged authentication or key event (OpenSSH Event 4).", "Verify source IP and SSH key ownership.", "OpenSSH Event ID 4"),
            NewRule("WLMM-034", "Office Application Spawning Shell / LOLBin", "Critical", "Initial Access", "T1566.001", "Microsoft Office process spawned cmd, powershell, wscript, mshta, or LOLBin.", "Likely malicious macro/exploit document: isolate host & inspect file.", "Office -> shell/LOLBin regex"),
            NewRule("WLMM-035", "Browser / PDF / Archive Spawning Script Host", "High", "Execution", "T1204.002", "Browser, PDF reader, or archive utility spawned shell or script interpreter.", "Check downloaded payload and quarantine archive/PDF.", "Browser/PDF/7z -> shell regex"),

            // ── Execution, Scripting & LOLBins (WLMM-036 – WLMM-048) ──
            NewRule("WLMM-036", "PowerShell Downgrade Attack (v2.0 Engine)", "High", "Execution", "T1059.001", "PowerShell invoked with -version 2 to bypass ScriptBlock logging & AMSI.", "Remove Windows PowerShell 2.0 Engine optional feature.", "Regex: -version 2"),
            NewRule("WLMM-037", "AMSI Bypass Technique Detected", "Critical", "Defense Evasion", "T1562.001", "Command or script attempts to patch AmsiScanBuffer or set amsiInitFailed.", "Inspect parent process and block memory-patching malware.", "Regex: AmsiScanBuffer / AmsiUtils"),
            NewRule("WLMM-038", "ETW Patching / Constrained Language Bypass", "High", "Defense Evasion", "T1562.001", "Script references EtwEventWrite, NtTraceEvent, or CLM downgrade bypass.", "Inspect full script block and Defender alerts.", "Regex: EtwEventWrite / FullLanguage"),
            NewRule("WLMM-039", "WScript / CScript Active Script Execution", "Medium", "Execution", "T1059.005", "Windows Script Host executed a .vbs, .vbe, .js, .jse, or .wsf script.", "Check script file path, signature, and originating email/download.", "Regex: wscript/cscript script"),
            NewRule("WLMM-040", "Suspicious Mshta Proxy Execution", "High", "Defense Evasion", "T1218.005", "mshta.exe invoked with remote URL, inline script, or .hta payload.", "Terminate mshta, inspect URL/HTA file, check persistence.", "Regex: mshta http/script/.hta"),
            NewRule("WLMM-041", "Msiexec Remote Package Installation", "High", "Defense Evasion", "T1218.007", "msiexec.exe executed an MSI package directly from HTTP/HTTPS or UNC share.", "Inspect remote MSI URL, hash, and installed artifacts.", "Regex: msiexec /i http or \\\\"),
            NewRule("WLMM-042", ".NET LOLBin Proxy (InstallUtil/MSBuild/Regasm)", "High", "Defense Evasion", "T1218.004", "Trusted .NET build/install utility executed suspicious XML/CS/DLL payload.", "Review project file or DLL and check AppLocker bypass attempt.", "Regex: msbuild/installutil/regasm"),
            NewRule("WLMM-043", "Signed Proxy Execution LOLBin (Forfiles/HH/CMSTP)", "Medium", "Defense Evasion", "T1218", "Abuse of forfiles, pcalua, hh.exe, cmstp, mavinject, or control.exe.", "Trace parent process and spawned child command line.", "Regex: proxy LOLBins"),
            NewRule("WLMM-044", "CLI Ingress File Download (Curl/Wget/BITS)", "Medium", "Command and Control", "T1105", "Command-line utility downloaded external payload over HTTP/HTTPS.", "Inspect target URL, downloaded file hash, and executing user.", "Regex: curl/wget/Start-BitsTransfer"),
            NewRule("WLMM-045", "Obfuscated cmd.exe Chaining / Dropper", "High", "Execution", "T1059.003", "cmd.exe invoked with caret obfuscation, PS drop, or chained script creation.", "De-obfuscate command line and review parent binary.", "Regex: cmd /c caret/echo ps1"),
            NewRule("WLMM-046", "WMI Remote or ShadowCopy Execution", "High", "Execution", "T1047", "WMIC/Invoke-WmiMethod used for remote exec or shadowcopy manipulation.", "Audit remote target host and invoked WMI class/method.", "Regex: wmic /node / shadowcopy"),
            NewRule("WLMM-047", "Python / Node / Perl Inline Network/Exec", "High", "Execution", "T1059.006", "Scripting runtime executed inline command referencing sockets or subprocess.", "Inspect full command line for reverse shell or dropper logic.", "Regex: python -c / node -e"),
            NewRule("WLMM-048", "WSL / Bash Subsystem Command Execution", "Medium", "Defense Evasion", "T1202", "Windows Subsystem for Linux or bash invoked inline command/download.", "Verify developer activity vs. Linux-based defense evasion.", "Regex: wsl/bash -c curl/nc"),

            // ── Persistence (WLMM-049 – WLMM-061) ──
            NewRule("WLMM-049", "Registry Run / RunOnce Persistence Modified", "High", "Persistence", "T1547.001", "Autostart Run/RunOnce or Explorer shell key created or modified.", "Validate target binary signature and remove unauthorized entries.", "Sysmon 12-14 / 4657 + Run key"),
            NewRule("WLMM-050", "Winlogon Shell / Userinit / Notify Hijack", "Critical", "Persistence", "T1547.004", "Winlogon registry key modified for logon persistence.", "Restore clean Winlogon values and scan referenced binary.", "Regex: Winlogon\\Shell|Userinit"),
            NewRule("WLMM-051", "IFEO Debugger / SilentProcessExit Hijack", "High", "Persistence", "T1546.012", "Image File Execution Options Debugger or SilentProcessExit configured.", "Check target executable key and remove unauthorized debugger.", "Regex: IFEO Debugger"),
            NewRule("WLMM-052", "AppInit_DLLs or HKCU COM Hijack", "High", "Persistence", "T1546.010", "AppInit_DLLs or per-user COM InprocServer32 registry hijack detected.", "Inspect injected DLL path and digital signature.", "Regex: AppInit_DLLs / HKCU CLSID"),
            NewRule("WLMM-053", "Startup Folder Artifact Dropped", "High", "Persistence", "T1547.001", "File written or referenced inside Windows Startup folder.", "Inspect dropped shortcut/script/executable immediately.", "Regex: Start Menu\\Programs\\Startup"),
            NewRule("WLMM-054", "Accessibility Feature Backdoor (Sticky Keys)", "Critical", "Persistence", "T1546.008", "Accessibility binary (sethc/utilman/osk/magnify) replaced or hijacked.", "Restore authentic system binaries with SFC /SCANNOW & audit admin.", "Regex: sethc/utilman + cmd"),
            NewRule("WLMM-055", "BITS Background Transfer Job Created", "Medium", "Persistence", "T1197", "Background Intelligent Transfer Service job created or transferred.", "Verify transfer URL and initiating executable.", "BITS-Client Event 3 / 59 / 60"),
            NewRule("WLMM-056", "Scheduled Task Created via CLI (schtasks)", "High", "Persistence", "T1053.005", "schtasks /create executed with SYSTEM, OnStart, or script payload.", "Inspect created task XML action and binary hash.", "Regex: schtasks /create"),
            NewRule("WLMM-057", "Windows Service Binary Path Reconfigured", "High", "Persistence", "T1543.003", "Existing service ImagePath/binpath changed via sc config or registry.", "Validate service owner and binary signature against baseline.", "Regex: sc config binpath="),
            NewRule("WLMM-058", "Netsh Helper DLL Registered", "High", "Persistence", "T1546.007", "netsh add helper registered a DLL for persistence inside netsh.", "Remove unauthorized helper DLL and check file provenance.", "Regex: netsh add helper"),
            NewRule("WLMM-059", "Unsigned/Writable-Path DLL Load (Sysmon 7)", "High", "Persistence", "T1574.001", "Process loaded a DLL from Temp, Downloads, or Users\\Public (Sysmon 7).", "Investigate DLL sideloading / search-order hijacking.", "Sysmon 7 + writable path"),
            NewRule("WLMM-060", "PowerShell Profile File Modified", "Medium", "Persistence", "T1546.013", "PowerShell user/all-host profile script referenced or modified.", "Inspect profile.ps1 contents for hidden persistence code.", "Regex: PowerShell_profile.ps1"),
            NewRule("WLMM-061", "Print Monitor DLL Persistence", "High", "Persistence", "T1547.010", "Registry modified under Control\\Print\\Monitors for SYSTEM DLL load.", "Verify printer vendor signature or remove rogue monitor key.", "Regex: Control\\Print\\Monitors"),

            // ── Privilege Escalation (WLMM-062 – WLMM-068) ──
            NewRule("WLMM-062", "UAC Bypass Attempt (Fodhelper / Eventvwr)", "High", "Privilege Escalation", "T1548.002", "Auto-elevating Windows binary or ms-settings hijack invoked.", "Inspect registry hijack keys and spawned elevated child process.", "Regex: fodhelper/eventvwr/sdclt"),
            NewRule("WLMM-063", "Token Impersonation / Potato Escalation", "Critical", "Privilege Escalation", "T1134.001", "Known Potato privilege escalation tool or SeImpersonate abuse detected.", "Isolate host immediately and inspect service account privileges.", "Regex: PrintSpoofer/GodPotato"),
            NewRule("WLMM-064", "Known Vulnerable Driver Load (BYOVD)", "Critical", "Privilege Escalation", "T1068", "Driver commonly abused for kernel EDR killing loaded (iqvw64e/dbutil/RTCore64).", "Block driver via WDAC/HVCI and investigate caller process.", "Sysmon 6/7045 + BYOVD list"),
            NewRule("WLMM-065", "Security/Telemetry Service Start Type Altered", "High", "Defense Evasion", "T1562.001", "Service startup type altered (System Event 7040) on security/logging service.", "Verify change ticket and restore Automatic startup immediately.", "Event 7040 + security svc"),
            NewRule("WLMM-066", "Domain / System Password Policy Modified", "High", "Privilege Escalation", "T1484", "Kerberos or password/lockout policy changed (Event 4713 / 4739).", "Verify authorized GPO/IAM policy change.", "Event ID 4713 / 4739"),
            NewRule("WLMM-067", "Account Enabled or Password Reset", "Medium", "Persistence", "T1098", "Disabled user enabled or password reset (Event 4722 / 4724 / 4738).", "Verify IT ticket and check if target account is privileged.", "Event ID 4722 / 4724 / 4738"),
            NewRule("WLMM-068", "SID History Added to Account", "Critical", "Privilege Escalation", "T1134.005", "SID history attribute modified/added (Event 4765 / 4766).", "Check for Active Directory golden SID-history persistence backdoor.", "Event ID 4765 / 4766"),

            // ── Defense Evasion & Anti-Forensics (WLMM-069 – WLMM-084) ──
            NewRule("WLMM-069", "Event Log Clearing Command Invoked", "Critical", "Defense Evasion", "T1070.001", "wevtutil cl, Clear-EventLog, or Remove-EventLog executed.", "Identify initiating user and preserve off-host forensic copies.", "Regex: wevtutil cl / Clear-EventLog"),
            NewRule("WLMM-070", "Event Log Service Shut Down", "Critical", "Defense Evasion", "T1562.002", "Windows Event Logging service shut down (Event 1100).", "Determine whether planned reboot or attacker tampering.", "Event ID 1100"),
            NewRule("WLMM-071", "Microsoft Defender Exclusion Added / Altered", "Critical", "Defense Evasion", "T1562.001", "AV exclusion path, extension, or process added (Defender 5007 / Add-MpPreference).", "Audit exclusion immediately; attackers hide malware in excluded folders.", "Defender 5007 + Exclusion / cmd"),
            NewRule("WLMM-072", "Defender Engine / Behavior Protection Tampered", "Critical", "Defense Evasion", "T1562.001", "Defender config changed, tampered, or behavior/IOAV disabled (5004/5008/5013).", "Restore Defender Tamper Protection and review admin session.", "Defender 5004/5008/5013 or regex"),
            NewRule("WLMM-073", "Windows Firewall Profile Disabled", "High", "Defense Evasion", "T1562.004", "Windows Firewall disabled via Event 2003 or netsh/PowerShell.", "Re-enable firewall profile and inspect unauthorized inbound ports.", "Firewall 2003 or state off regex"),
            NewRule("WLMM-074", "AppLocker / WDAC / CodeIntegrity Block", "High", "Defense Evasion", "T1562", "Unsigned/blocked executable or driver caught by AppLocker or CodeIntegrity.", "Inspect blocked binary path, hash, and requesting user.", "AppLocker 8004/8007 or CI 3004/3033"),
            NewRule("WLMM-075", "AMSI Blocked Malicious Script Content", "High", "Execution", "T1562.001", "AMSI flagged script content as malicious (AMSI 1101 or Defender 1118/1119).", "Review calling interpreter process and remediate script source.", "AMSI 1101 / Defender 1118-1119"),
            NewRule("WLMM-076", "Process Tampering / Hollowing (Sysmon 25)", "Critical", "Defense Evasion", "T1055.012", "Sysmon detected process image replacement or hollowing (Event 25).", "Isolate host and collect process memory dump immediately.", "Sysmon Event ID 25"),
            NewRule("WLMM-077", "Alternate Data Stream (ADS) Created", "Medium", "Defense Evasion", "T1564.004", "NTFS alternate data stream hash logged (Sysmon Event 15).", "Inspect Mark-of-the-Web URL or hidden payload stored in ADS.", "Sysmon Event ID 15"),
            NewRule("WLMM-078", "File Creation Timestomping (Sysmon 2)", "High", "Defense Evasion", "T1070.006", "Executable or file creation timestamp altered intentionally (Sysmon Event 2).", "Compare MFT timestamps and inspect binary provenance.", "Sysmon Event ID 2"),
            NewRule("WLMM-079", "Hidden Attribute / SafeBoot Tampering", "High", "Defense Evasion", "T1564.001", "attrib +h/+s on executable/script or bcdedit safeboot modification.", "Common ransomware evasion step: inspect boot configuration and files.", "Regex: attrib +h/+s / safeboot"),
            NewRule("WLMM-080", "Anti-Forensics (USN Journal / Prefetch Wipe)", "Critical", "Defense Evasion", "T1070.004", "Attempt to delete USN journal, Prefetch files, or SRUM database.", "Preserve remaining volatile artifacts immediately and investigate host.", "Regex: fsutil usn deletejournal"),
            NewRule("WLMM-081", "System Clock / Time Altered", "Medium", "Defense Evasion", "T1070.006", "System time was explicitly modified (Security Event 4616).", "Verify NTP sync vs. attacker log-timeline manipulation.", "Event ID 4616"),
            NewRule("WLMM-082", "Process Injection API / Framework Signature", "Critical", "Privilege Escalation", "T1055", "Script/command references VirtualAllocEx, WriteProcessMemory, or CobaltStrike.", "Capture full memory & script block; isolate endpoint.", "Regex: injection APIs/frameworks"),
            NewRule("WLMM-083", "Critical OS Process Access (csrss/winlogon)", "High", "Defense Evasion", "T1562.001", "Suspicious handle opened into csrss.exe or winlogon.exe (Sysmon 10).", "Verify legitimate system tool vs. EDR unhooking/token theft.", "Sysmon 10 -> csrss/winlogon"),
            NewRule("WLMM-084", "PowerShell History Disabled or Deleted", "Medium", "Defense Evasion", "T1070.003", "PSReadLine history saving disabled or ConsoleHost_history.txt deleted.", "Check preceding PowerShell 4104 ScriptBlock events.", "Regex: HistorySaveStyle SaveNothing"),

            // ── Credential Access (WLMM-085 – WLMM-095) ──
            NewRule("WLMM-085", "LSASS Suspicious Process Handle (Sysmon 10)", "Critical", "Credential Access", "T1003.001", "Process opened high-privilege memory handle against lsass.exe.", "Verify source binary signature immediately; likely credential dump.", "Sysmon 10 -> lsass + mask"),
            NewRule("WLMM-086", "Kerberoasting RC4 TGS Request (4769)", "High", "Credential Access", "T1558.003", "Kerberos service ticket requested with RC4 encryption (0x17) for service SPN.", "Audit requesting host for Rubeus/Impacket; migrate SPNs to gMSA/AES.", "Event 4769 + 0x17"),
            NewRule("WLMM-087", "AS-REP Roasting Pre-Auth Disabled (4768)", "High", "Credential Access", "T1558.004", "Kerberos TGT requested with PreAuthType 0 (no pre-authentication).", "Enable Kerberos pre-authentication and reset affected password.", "Event 4768 + PreAuthType 0"),
            NewRule("WLMM-088", "Kerberos Ticket Forgery Tooling (Golden/Silver)", "Critical", "Credential Access", "T1558.001", "Detected Rubeus or Golden/Silver Ticket command indicators.", "Rotate krbtgt twice (10h apart) and isolate source workstation.", "Regex: Rubeus / kerberos::golden"),
            NewRule("WLMM-089", "Credential Vault / DPAPI Secret Access", "High", "Credential Access", "T1555.004", "Windows Credential Manager, cmdkey, or DPAPI secrets enumerated.", "Verify authorized backup tool vs. infostealer/SharpDPAPI.", "Regex: vaultcmd / cmdkey / dpapi"),
            NewRule("WLMM-090", "Browser Saved Passwords / Cookies Access", "High", "Credential Access", "T1555.003", "Chrome/Edge/Firefox credential store files accessed suspiciously.", "Scan host for infostealers and rotate saved browser credentials.", "Regex: Login Data / key4.db"),
            NewRule("WLMM-091", "Password / Unattend / GPP File Hunting", "High", "Credential Access", "T1552.001", "Command searched for passwords or unattend/Groups.xml cpassword files.", "Check accessible shares for plaintext secrets and remove them.", "Regex: unattend.xml / cpassword"),
            NewRule("WLMM-092", "DCSync Directory Replication Abuse", "Critical", "Credential Access", "T1003.006", "Non-DC replication GUID requested or lsadump::dcsync detected.", "Emergency AD compromise response: revoke privileges & rotate krbtgt.", "Event 4662 DS-Replication GUID"),
            NewRule("WLMM-093", "NTLM Relay / Coercion / Responder Tooling", "Critical", "Credential Access", "T1557.001", "Detected Responder, Inveigh, ntlmrelayx, PetitPotam, or Coercer.", "Disable LLMNR/NBT-NS, enforce SMB signing & EPA.", "Regex: Responder/ntlmrelayx"),
            NewRule("WLMM-094", "Keylogger / Clipboard / Screen Capture API", "High", "Collection", "T1056.001", "Script/command references GetAsyncKeyState, hook APIs, or clipboard theft.", "Inspect process binary and check data exfiltration connections.", "Regex: keylog / clipboard API"),
            NewRule("WLMM-095", "Password Spraying Across Multiple Accounts", "High", "Credential Access", "T1110.003", "5+ distinct user accounts failed logon (4625) in 3m from the same source.", "Block source IP, enable smart lockout, and check targeted users.", "4625 >= 5 distinct users / 3m"),

            // ── Discovery & Lateral Movement (WLMM-096 – WLMM-105) ──
            NewRule("WLMM-096", "Active Directory / BloodHound Enumeration", "High", "Discovery", "T1087.002", "AD reconnaissance tool (SharpHound, BloodHound, AdFind, nltest) detected.", "Inspect initiating endpoint for compromised domain account.", "Regex: BloodHound/AdFind/nltest"),
            NewRule("WLMM-097", "Network / Admin Group Reconnaissance", "Medium", "Discovery", "T1046", "Port scan or local admin/network share enumeration command detected.", "Correlate with following lateral movement or brute-force attempts.", "Regex: nmap/net view/whoami /all"),
            NewRule("WLMM-098", "PsExec / Impacket Lateral Execution", "High", "Lateral Movement", "T1569.002", "PsExec, PaExec, RemCom, wmiexec, smbexec, or atexec activity detected.", "Verify IT admin change ticket vs. unauthorized lateral spread.", "Regex: PSEXESVC / impacket"),
            NewRule("WLMM-099", "Suspicious C2 / Lateral Named Pipe (Sysmon 17/18)", "Critical", "Command and Control", "T1021.002", "Known CobaltStrike/PsExec/Metasploit named pipe created or connected.", "Isolate endpoint immediately and hunt matching pipe across fleet.", "Sysmon 17/18 + C2 pipe regex"),
            NewRule("WLMM-100", "RDP Hijacking / Shadowing / PortProxy", "High", "Lateral Movement", "T1563.002", "tscon, mstsc /shadow, or netsh interface portproxy tunnel configured.", "Remove rogue portproxy rules and inspect admin session.", "Regex: tscon / shadow / portproxy"),
            NewRule("WLMM-101", "DCOM Lateral Movement Indicator", "High", "Lateral Movement", "T1021.003", "Abuse of MMC20.Application, ShellWindows, or Excel COM lateral object.", "Review RPC traffic and parent/target host relationship.", "Regex: MMC20 / ShellWindows"),
            NewRule("WLMM-102", "WinRM TrustedHosts / PSRemoting Modified", "High", "Lateral Movement", "T1021.006", "WSMan TrustedHosts modified or PowerShell Remoting forcefully enabled.", "Audit WSMan config and restrict WinRM to management VLAN.", "Regex: TrustedHosts / quickconfig"),
            NewRule("WLMM-103", "AV / EDR / Security Software Enumeration", "Medium", "Discovery", "T1518.001", "Command enumerated running services, AV filters, or Defender status.", "Correlate with subsequent tampering or payload staging.", "Regex: fltmc / sc query windefend"),
            NewRule("WLMM-104", "Remote Scheduled Task or Service Creation", "High", "Lateral Movement", "T1053.005", "schtasks or sc.exe invoked against a remote host.", "Validate authorized deployment vs. lateral persistence.", "Regex: schtasks /s / sc \\\\host"),
            NewRule("WLMM-105", "Data Staging / Passworded Archive Export", "Medium", "Collection", "T1560.001", "Large robocopy/7z encrypted archive/Compress-Archive staged to Temp/share.", "Inspect archive contents and monitor outbound exfiltration.", "Regex: 7z -p / robocopy / staging"),

            // ── C2, Tunneling, RMM & Exfiltration (WLMM-106 – WLMM-115) ──
            NewRule("WLMM-106", "Suspicious DNS Query (Tunnel / Webhook / .onion)", "High", "Command and Control", "T1071.004", "DNS query matched Tor/tunnel/pastebin/webhook/raw-payload domain.", "Block domain at DNS sinkhole and trace requesting process.", "Sysmon 22 / DNS regex"),
            NewRule("WLMM-107", "Reverse Shell / C2 Tunnel Binary", "Critical", "Command and Control", "T1059", "Detected ncat, socat, powercat, chisel, ligolo, frpc, sliver, or beacon.", "Terminate process immediately, block remote IP, and isolate host.", "Regex: nc/chisel/ligolo/sliver"),
            NewRule("WLMM-108", "Unauthorized RMM / Remote Access Tool", "Medium", "Command and Control", "T1219", "AnyDesk, TeamViewer, RustDesk, ScreenConnect, MeshAgent, or cloudflared seen.", "Verify approved IT tool; attackers abuse legitimate RMM for persistence.", "Regex: RMM tool list"),
            NewRule("WLMM-109", "Cloud Storage / Bulk Exfiltration Utility", "High", "Exfiltration", "T1567.002", "rclone, megasync, azcopy, aws s3 cp, gsutil, or winscp CLI invoked.", "Verify authorized backup job vs. ransomware double-extortion theft.", "Regex: rclone/azcopy/winscp"),
            NewRule("WLMM-110", "Outbound Network Connection From LOLBin/Script", "High", "Command and Control", "T1071.001", "Script interpreter or LOLBin initiated outbound network socket (Sysmon 3).", "Inspect destination IP/domain and parent command line.", "Sysmon 3 + script/LOLBin image"),
            NewRule("WLMM-111", "Tor / SOCKS Proxy / SSH Reverse Tunnel", "High", "Command and Control", "T1090", "tor.exe, proxychains, gost, or SSH/plink reverse port-forward detected.", "Block tunnel egress and inspect listening loopback ports.", "Regex: tor / plink -R / ssh -D"),
            NewRule("WLMM-112", "Discord / Telegram / Pastebin Data Exfil URL", "High", "Exfiltration", "T1567", "Outbound webhook or anonymous file-drop URL referenced in logs.", "Often infostealer/exfil beacon: block URL & inspect source process.", "Regex: webhook/telegram/transfer.sh"),
            NewRule("WLMM-113", "Windows Hosts File Tampered", "High", "Impact", "T1565.001", "Reference or write touching System32\\drivers\\etc\\hosts.", "Inspect hosts entries for AV/update domain hijacking.", "Regex: drivers\\etc\\hosts"),
            NewRule("WLMM-114", "Firewall Dropped High-Risk Inbound Port", "Medium", "Discovery", "T1046", "Firewall dropped packet targeting RDP/SMB/WinRM/DB/C2 port.", "Review attacking source IP for scanning or brute-force.", "pfirewall DROP high-risk port"),
            NewRule("WLMM-115", "Connection to Common C2 / Beacon Port", "High", "Command and Control", "T1571", "Outbound socket targeted classic C2/proxy port (4444/1337/5555/9001/9050/31337).", "Capture owning process hash and block destination IP.", "Sysmon 3 + C2 port list"),

            // ── Impact, Ransomware, Server Roles & 3rd-Party Logs (WLMM-116 – WLMM-125) ──
            NewRule("WLMM-116", "Ransomware Extension / Ransom Note Created", "Critical", "Impact", "T1486", "Known ransomware encrypted extension or ransom note filename detected.", "EMERGENCY: Isolate host immediately and suspend affected SMB shares.", "Regex: .lockbit/.akira/README_RESTORE"),
            NewRule("WLMM-117", "Disk / Backup Wiping Utility Invoked", "Critical", "Impact", "T1485", "diskshadow, sdelete, cipher /w, wbadmin delete backup, or root wipe detected.", "Isolate endpoint and verify immutable offline backup integrity.", "Regex: diskshadow/sdelete/cipher /w"),
            NewRule("WLMM-118", "Ransomware Stopping Backup / DB / AV Service", "Critical", "Impact", "T1489", "Command stopped VSS, SQL, Exchange, Veeam, Backup, or AV/EDR service.", "High-confidence ransomware prep: disconnect host immediately.", "Regex: net stop vss/sql/veeam/av"),
            NewRule("WLMM-119", "AD Computer Account / DS Object Tampering", "Medium", "Persistence", "T1484", "Computer account created/modified/deleted (4741/4742/4743) on AD/DC.", "Verify authorized domain join vs. machine-account abuse.", "Event ID 4741 / 4742 / 4743"),
            NewRule("WLMM-120", "ADCS Certificate Request / ESC Abuse", "High", "Credential Access", "T1649", "ADCS certificate template/request anomaly (4886/4887/4898) or Certipy/Certify.", "Audit certificate templates for ESC1-ESC8 misconfigurations.", "ADCS 4886/4887/4898 or Certipy"),
            NewRule("WLMM-121", "GPO / Delegation / ShadowCredentials Change", "Critical", "Privilege Escalation", "T1484.001", "Directory object changed for GPO path, delegation, or KeyCredentialLink (5136).", "Verify authorized AD change; inspect msDS-KeyCredentialLink.", "Event 5136 + GPO/delegation"),
            NewRule("WLMM-122", "IIS WebShell / Log4Shell / RCE Attempt", "Critical", "Initial Access", "T1505.003", "Detected JNDI Log4Shell probe, w3wp spawning shell, or webroot ASPX drop.", "Isolate IIS server, inspect inetpub\\wwwroot, rotate web app secrets.", "Regex: jndi / w3wp->shell / aspx"),
            NewRule("WLMM-123", "DNS / DHCP Server Rogue / Zone Tampering", "High", "Credential Access", "T1557", "Unauthorized DNS zone edit (541/542/544) or DHCP rogue/exhaustion event.", "Verify DNS/DHCP server authorization and zone integrity.", "DNS 541-544 / DHCP 10-15/1046"),
            NewRule("WLMM-124", "Hyper-V / Failover Cluster Disruption", "High", "Impact", "T1485", "Failover cluster node/resource failure (1135/1205/1230) or Hyper-V admin alert.", "Inspect cluster quorum health and rule out VM-level ransomware.", "Cluster 1135/1205/1230 / Hyper-V"),
            NewRule("WLMM-125", "Database / Container / 3rd-Party Auth Abuse", "High", "Initial Access", "T1190", "3rd-party DB/Docker/Redis/SSH log shows injection, auth burst, or privileged escape.", "Audit exposed service port, rotate DB credentials, check container isolation.", "3rd-party DB/Redis/Docker regex"),

            // ── Tracking DB Threat Intel, GeoIP, Beaconing & Next-Gen Rules (WLMM-126 – WLMM-145) ──
            NewRule("WLMM-126", "Spamhaus DROP Cybercrime Netblock Hit", "Critical", "Command and Control", "T1071", "Network log matched a hijacked/bulletproof CIDR in Spamhaus DROP v4/v6.", "Block CIDR immediately at perimeter firewall and isolate talking host.", "Tracking DB: Spamhaus DROP"),
            NewRule("WLMM-127", "IPsum High-Confidence Malicious IP (4+ Feeds)", "Critical", "Command and Control", "T1071.001", "Remote IP appears on 4 or more aggregated threat blacklists in IPsum.", "Block IP immediately, kill active sockets, and investigate owning process.", "Tracking DB: IPsum score >= 4"),
            NewRule("WLMM-128", "IPsum Suspicious Threat IP (2–3 Feeds)", "High", "Command and Control", "T1071", "Remote IP appears on 2–3 blacklists in IPsum threat intelligence feed.", "Correlate destination port, DNS query, and process command line.", "Tracking DB: IPsum score 2–3"),
            NewRule("WLMM-129", "Live Tor Exit Node Network / Auth Activity", "High", "Command and Control", "T1090.003", "Connection or login matched an active Tor Exit Node (Tor Bulk List / IP2Proxy).", "Verify business justification; enforce conditional access & block Tor ingress.", "Tracking DB: TorExit / PX10"),
            NewRule("WLMM-130", "Anonymous VPN / Public / Web Proxy Hit", "Medium", "Defense Evasion", "T1090.002", "Remote IP classified by IP2Proxy PX10 as VPN, PUB, WEB, or Residential Proxy.", "Correlate with user identity, MFA status, and impossible-travel checks.", "Tracking DB: IP2Proxy PX10"),
            NewRule("WLMM-131", "Hosting / Cloud ASN Inbound Remote Auth", "High", "Initial Access", "T1078", "RDP/WinRM/SSH/4624 logon originated from a DataCenter/Hosting ASN.", "Verify corporate bastion IP allowlist; investigate unauthorized cloud jump box.", "Tracking DB: DCH ASN + Remote Auth"),
            NewRule("WLMM-132", "C2 Periodic Beaconing Callback Detected", "Critical", "Command and Control", "T1071.001", "Statistical interval analysis detected low-jitter periodic callbacks (CV < 0.22).", "Inspect process memory/sockets for C2 implant and capture PCAP.", "Tracking DB: Beacon CV < 0.22"),
            NewRule("WLMM-133", "Impossible Travel Authentication", "Critical", "Initial Access", "T1078.004", "Same account logged in from two distant geolocations requiring > 900 km/h speed.", "Revoke session tokens immediately, reset password, and check VPN logs.", "Tracking DB: Haversine > 900 km/h"),
            NewRule("WLMM-134", "DNS Tunneling / High-Entropy Subdomain", "High", "Command and Control", "T1071.004", "DNS query contained an unusually long high-entropy subdomain label (exfil/C2).", "Sinkhole domain and inspect originating process for dns2tcp/iodine/C2.", "Sysmon 22 / DNS entropy >= 3.8"),
            NewRule("WLMM-135", "Non-Standard Outbound Port From System Binary", "High", "Command and Control", "T1571", "System/script binary connected outbound on non-standard port (not 53/80/123/443).", "Validate remote IP Geo/ASN and parent command line.", "Sysmon 3 + non-standard port"),
            NewRule("WLMM-136", "Port Scan / Horizontal Sweep Detected", "High", "Discovery", "T1046", "Same remote IP probed 10+ distinct ports within 60 seconds.", "Block scanner IP at firewall and audit exposed listening services.", "Tracking DB: >=10 ports / 60s"),
            NewRule("WLMM-137", "RDP / SMB / WinRM Exposed to Public Internet", "Critical", "Initial Access", "T1133", "Remote admin service (3389/445/5985/5986) accepted connection from a public IP.", "Restrict to VPN/Zero-Trust immediately and rotate exposed admin passwords.", "Public IP + 3389/445/5985"),
            NewRule("WLMM-138", "New Country Observed for Account (Geo-Novelty)", "Medium", "Initial Access", "T1078", "Account authenticated from a country never previously observed in session baseline.", "Confirm expected travel or VPN region with the user.", "Tracking DB: User Geo Baseline"),
            NewRule("WLMM-139", "Potential Outbound Data Exfiltration Burst", "High", "Exfiltration", "T1041", "40+ outbound connections to the same external IP within 60 seconds.", "Inspect transferred volume, process tree, and archive staging logs.", "Tracking DB: >=40 hits/60s"),
            NewRule("WLMM-140", "ClickFix / Clipboard Run-Dialog Execution", "Critical", "Execution", "T1204.004", "Detected Win+R / clipboard-cradle social-engineering execution pattern.", "Isolate endpoint immediately; inspect browser history & clipboard loader.", "Regex: ClickFix / IEX gcb"),
            NewRule("WLMM-141", "MFA Fatigue / Push Bombing Pattern", "High", "Credential Access", "T1621", "Repeated denied MFA / push-notification challenge failures detected.", "Warn user, reset credentials immediately, and enforce number matching.", "Regex: MFA denied / 500121"),
            NewRule("WLMM-142", "WSL / Container Escape Privileged Exec", "Critical", "Privilege Escalation", "T1611", "Detected --privileged, docker.sock mount, nsenter, or host escape reference.", "Audit container runtime policy and isolate compromised host.", "Regex: Container Escape"),
            NewRule("WLMM-143", "Distributed Credential Stuffing Across IPs", "Critical", "Credential Access", "T1110.004", "Failed logons targeting the same account arrived from 4+ distinct source IPs.", "Enable smart lockout, MFA, and block participating ASN/proxy ranges.", "Tracking DB: 4+ IPs -> 1 user"),
            NewRule("WLMM-144", "Cloud Metadata SSRF Probe (169.254.169.254)", "Critical", "Credential Access", "T1552.005", "Log referenced cloud instance metadata endpoint (IMDS token/credential theft).", "Block IMDSv1, require IMDSv2 hop-limit 1, and inspect web app SSRF.", "Regex: 169.254.169.254"),
            NewRule("WLMM-145", "LOLBin Communicating With Threat / Proxy IP", "Critical", "Command and Control", "T1105", "Living-off-the-land binary or script contacted a flagged threat/proxy/Tor/Spamhaus IP.", "Terminate process, capture hash & memory dump, and block remote IP.", "LOLBin + IP Risk >= 45"),
            NewRule("WLMM-146", "C2IntelFeeds Active C2 IP Communication", "Critical", "Command and Control", "T1071.001", "Remote IP matched an active Command-and-Control server in C2IntelFeeds (30-day feed).", "Isolate host immediately, capture memory/PCAP, and block C2 IP at firewall.", "Tracking DB: C2IntelFeeds 30-day"),
            NewRule("WLMM-147", "FireHOL Level 1 Blocklisted IP Hit", "High", "Command and Control", "T1071", "Network traffic touched a CIDR listed in FireHOL Level 1 aggregated threat blocklist.", "Verify owning process, block subnet at perimeter, and inspect lateral traffic.", "Tracking DB: FireHOL Level 1"),
            NewRule("WLMM-148", "Malicious Domain Hit (Hagezi TIF / Maltrail / SigBase)", "Critical", "Command and Control", "T1071.004", "DNS query matched a malware, phishing, or C2 domain in Hagezi TIF, Maltrail, or signature-base.", "Sinkhole domain immediately and inspect initiating process & command line.", "Sysmon 22 / DNS + TIF/Maltrail"),
            NewRule("WLMM-149", "LOLDrivers Vulnerable Kernel Driver (BYOVD)", "Critical", "Privilege Escalation", "T1068", "Driver load matched a known-vulnerable or malicious driver hash/name in LOLDrivers.", "Block driver via WDAC/HVCI vulnerable-driver blocklist and investigate caller.", "Sysmon 6/7045 + LOLDrivers"),
            NewRule("WLMM-150", "signature-base Known-Malicious File Hash", "Critical", "Execution", "T1204", "Event hash (SHA-256 / MD5) matched Neo23x0 signature-base threat intelligence IOCs.", "Quarantine binary immediately, capture triage package, and hunt hash fleet-wide.", "Sysmon / Event Hash + SigBase"),
            NewRule("WLMM-151", "Maltrail Known Mass Scanner Activity", "Medium", "Discovery", "T1046", "Remote IP or subnet matched Maltrail's active internet mass-scanner feed.", "Verify whether expected security scanning; otherwise block at firewall.", "Tracking DB: Maltrail mass_scanner"),
            NewRule("WLMM-152", "Abuse.ch Feodo Botnet C2 IP Hit", "Critical", "Command and Control", "T1071.001", "Remote IP matched an active botnet Command-and-Control server in Abuse.ch Feodo Tracker.", "Isolate endpoint immediately, dump memory/process tree, and block IP at perimeter.", "Tracking DB: Abuse.ch Feodo C2"),
            NewRule("WLMM-153", "Multi-Feed Known Attacker IP Hit", "High", "Reconnaissance", "T1595", "Network event touched an IP listed in CINS Army, ET Compromised, DShield, GreenSnow, or Blocklist.de.", "Inspect initiating process and block attacker IP or /24 at firewall.", "Tracking DB: CINS/ET/DShield/GreenSnow/Blocklist.de"),
            NewRule("WLMM-154", "Spamhaus ASN-DROP Bulletproof/Hijacked ASN", "High", "Command and Control", "T1583.003", "Traffic reached an Autonomous System listed in Spamhaus ASN-DROP.", "Verify business justification; block rogue ASN ranges and hunt for C2 callbacks.", "Tracking DB: Spamhaus ASN-DROP"),
            NewRule("WLMM-155", "OpenPhish / URLhaus Active Phishing or Malware Domain", "Critical", "Initial Access", "T1566.002", "DNS query matched a live phishing or malware distribution domain in OpenPhish or URLhaus.", "Sinkhole domain immediately, isolate host, and reset user credentials if clicked.", "Sysmon 22 / DNS + OpenPhish/URLhaus"),
            NewRule("WLMM-156", "LOLRMM Remote Monitoring & Management Tool Activity", "Medium", "Command and Control", "T1219", "Execution matched a known RMM binary tracked by LOLRMM (commonly abused by ransomware operators).", "Confirm authorized IT remote support; otherwise terminate and remove unauthorized RMM.", "Process / CommandLine + LOLRMM"),
            NewRule("WLMM-157", "HijackLibs DLL Sideloading / Search-Order Hijack", "High", "Persistence", "T1574.002", "Image load from a writable path matched a DLL tracked in HijackLibs for sideloading/hijacking.", "Verify digital signature of DLL and parent executable; quarantine if unsigned or misplaced.", "Sysmon 7 + HijackLibs"),
            NewRule("WLMM-158", "Abuse.ch SSLBL Malicious JA3 TLS Fingerprint", "Critical", "Command and Control", "T1573.002", "TLS client fingerprint (JA3 MD5) matched a known botnet/malware signature in Abuse.ch SSLBL.", "Capture PCAP, isolate initiating process/host, and block destination C2 server.", "Suricata/Zeek/TLS ja3 + SSLBL"),
            NewRule("WLMM-159", "ThreatHunting-Keywords High-Severity Indicator", "High", "Execution", "T1059", "Command, script, or artifact matched a high-severity (>=9) indicator in mthcht ThreatHunting-Keywords.", "Review full command line, parent process, and owning user for offensive tooling.", "Exec/Script/Artifact + SIMD HuntKw")
        ];

        _ruleById = Rules.ToDictionary(r => r.RuleId, StringComparer.OrdinalIgnoreCase);
        foreach (var r in Rules) _ruleStates[r.RuleId] = true;
    }

    public bool ToggleRule(string ruleId, bool enabled)
    {
        if (!_ruleById.TryGetValue(ruleId, out var r)) return false;
        r.Enabled = enabled;
        _ruleStates[r.RuleId] = enabled;
        return true;
    }

    public int SetAllRules(bool enabled)
    {
        foreach (var r in Rules)
        {
            r.Enabled = enabled;
            _ruleStates[r.RuleId] = enabled;
        }
        return Rules.Count;
    }

    public ThreatAlert? Evaluate(UnifiedLogEvent ev)
    {
        var id = ev.EventId;
        var ch = ev.ChannelOrPath;
        var combined = $"{ev.Message}\n{ev.CommandLine}";
        var isSysmon = ch.Contains("Sysmon", StringComparison.OrdinalIgnoreCase);
        var isDefender = ch.Contains("Defender", StringComparison.OrdinalIgnoreCase);
        var isFirewall = ch.Contains("Firewall", StringComparison.OrdinalIgnoreCase) || ev.SourceName.Contains("pfirewall", StringComparison.OrdinalIgnoreCase);
        var isFileArt = ev.SourceKind == "FileArtifact";

        // ── 1. Ultra-fast O(1) Event-ID & Channel Rules ──
        if (id.HasValue)
        {
            switch (id.Value)
            {
                case 1102 when IsOn("WLMM-001"): return Alert("WLMM-001", ev, ev.Message);
                case 104 when ch.Equals("System", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-002"): return Alert("WLMM-002", ev, ev.Message);
                case 1100 when IsOn("WLMM-070"): return Alert("WLMM-070", ev, ev.Message);
                case 4719 when IsOn("WLMM-013"): return Alert("WLMM-013", ev, ev.Message);
                case 4616 when IsOn("WLMM-081"): return Alert("WLMM-081", ev, ev.Message);
                case 4765 or 4766 when IsOn("WLMM-068"): return Alert("WLMM-068", ev, ev.Message);
                case 4713 or 4739 when IsOn("WLMM-066"): return Alert("WLMM-066", ev, ev.Message);
                case 4720 when IsOn("WLMM-011"): return Alert("WLMM-011", ev, ev.Message);
                case 4722 or 4724 or 4738 when IsOn("WLMM-067"): return Alert("WLMM-067", ev, ev.Message);
                case 4728 or 4732 or 4756 when IsOn("WLMM-012"): return Alert("WLMM-012", ev, ev.Message);
                case 4740 when IsOn("WLMM-022"): return Alert("WLMM-022", ev, ev.Message);
                case 4741 or 4742 or 4743 when IsOn("WLMM-119"): return Alert("WLMM-119", ev, ev.Message);
                case 4698 or 4702 when IsOn("WLMM-010"): return Alert("WLMM-010", ev, ev.Message);
                case 4648 when IsOn("WLMM-027"): return Alert("WLMM-027", ev, ev.Message);
                case 5001 or 5010 or 5012 when isDefender && IsOn("WLMM-014"): return Alert("WLMM-014", ev, ev.Message);
                case 5007 when isDefender && combined.Contains("Exclusion", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-071"): return Alert("WLMM-071", ev, ev.Message);
                case 5004 or 5008 or 5013 when isDefender && IsOn("WLMM-072"): return Alert("WLMM-072", ev, ev.Message);
                case 1116 or 1117 when isDefender && IsOn("WLMM-015"): return Alert("WLMM-015", ev, ev.Message);
                case 1118 or 1119 when isDefender && IsOn("WLMM-075"): return Alert("WLMM-075", ev, ev.Message);
                case 1101 when ch.Contains("Antimalware-Scan-Interface", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-075"): return Alert("WLMM-075", ev, ev.Message);
                case 4 or 16 when isSysmon && IsOn("WLMM-016"): return Alert("WLMM-016", ev, ev.Message);
                case 2 when isSysmon && IsOn("WLMM-078"): return Alert("WLMM-078", ev, ev.Message);
                case 6 when isSysmon:
                    if (Corpus is not null && IsOn("WLMM-149"))
                    {
                        var drvMatch = DriverFileNameRegex().Match(combined);
                        var drvHit = Corpus.LookupVulnerableDriver(combined, drvMatch.Success ? drvMatch.Groups[1].Value : null);
                        if (drvHit is not null)
                            return Alert("WLMM-149", ev, $"LOLDrivers match: {drvHit.Name} ({drvHit.Category}) · {drvHit.FileName} · SHA256={drvHit.Sha256}");
                    }
                    if (ByovdDriverRegex().IsMatch(combined) && IsOn("WLMM-064")) return Alert("WLMM-064", ev, ev.Message);
                    break;
                case 7 when isSysmon && WritablePathRegex().IsMatch(combined):
                    if (Corpus is not null && IsOn("WLMM-157"))
                    {
                        var imgMatch = ImageLoadedDllRegex().Match(combined);
                        var hlHit = imgMatch.Success ? Corpus.LookupHijackLib(imgMatch.Groups[1].Value) : null;
                        if (hlHit is not null)
                            return Alert("WLMM-157", ev, $"HijackLibs DLL '{hlHit.DllName}' ({hlHit.Vendor}) loaded from writable path. Expected: {hlHit.ExpectedLocations}");
                    }
                    if (IsOn("WLMM-059")) return Alert("WLMM-059", ev, ev.Message);
                    break;
                case 8 when isSysmon && IsOn("WLMM-017"): return Alert("WLMM-017", ev, ev.Message);
                case 10 when isSysmon:
                    if (combined.Contains("lsass.exe", StringComparison.OrdinalIgnoreCase) && LsassAccessMaskRegex().IsMatch(combined) && IsOn("WLMM-085"))
                        return Alert("WLMM-085", ev, combined);
                    if ((combined.Contains("csrss.exe", StringComparison.OrdinalIgnoreCase) || combined.Contains("winlogon.exe", StringComparison.OrdinalIgnoreCase)) && IsOn("WLMM-083"))
                        return Alert("WLMM-083", ev, combined);
                    break;
                case 15 when isSysmon && IsOn("WLMM-077"): return Alert("WLMM-077", ev, ev.Message);
                case 17 or 18 when isSysmon && C2PipeRegex().IsMatch(combined) && IsOn("WLMM-099"): return Alert("WLMM-099", ev, combined);
                case 19 or 20 or 21 when isSysmon && IsOn("WLMM-019"): return Alert("WLMM-019", ev, ev.Message);
                case 22 when isSysmon:
                    if (IsOn("WLMM-155") || IsOn("WLMM-148"))
                    {
                        var qm = DnsQueryNameRegex().Match(combined);
                        if (qm.Success)
                        {
                            var qDom = qm.Groups[1].Value;
                            var phishHit = IsOn("WLMM-155") ? TrackingDb?.FindPhishOrUrlhausDomain(qDom) : null;
                            if (phishHit is not null)
                                return Alert("WLMM-155", ev, $"Phishing/Malware DNS query '{qDom}' matched '{phishHit}' (OpenPhish / URLhaus).");
                            if (IsOn("WLMM-148"))
                            {
                                var tifHit = TrackingDb?.FindHageziMaliciousDomain(qDom);
                                var badHit = tifHit ?? Corpus?.FindBadDomain(qDom);
                                if (badHit is not null)
                                {
                                    var srcLabel = tifHit is not null ? "Hagezi TIF" : "Maltrail/signature-base";
                                    return Alert("WLMM-148", ev, $"Malicious DNS query '{qDom}' matched '{badHit}' ({srcLabel}).");
                                }
                            }
                        }
                    }
                    if (SuspiciousDnsRegex().IsMatch(combined) && IsOn("WLMM-106")) return Alert("WLMM-106", ev, combined);
                    break;
                case 25 when isSysmon && IsOn("WLMM-076"): return Alert("WLMM-076", ev, ev.Message);
                case 3 when isSysmon:
                    if (C2PortRegex().IsMatch(combined) && IsOn("WLMM-115")) return Alert("WLMM-115", ev, combined);
                    if (LolbinProcPathRegex().IsMatch(ev.ProcessName) && IsOn("WLMM-110")) return Alert("WLMM-110", ev, combined);
                    break;
                case 5861 when ch.Contains("WMI", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-019"): return Alert("WLMM-019", ev, ev.Message);
                case 7045 or 4697:
                    if (ByovdDriverRegex().IsMatch(combined) && IsOn("WLMM-064")) return Alert("WLMM-064", ev, combined);
                    if (PsexecLateralRegex().IsMatch(combined) && IsOn("WLMM-098")) return Alert("WLMM-098", ev, combined);
                    if (IsOn("WLMM-009")) return Alert("WLMM-009", ev, ev.Message);
                    break;
                case 7040 when (combined.Contains("disabled", StringComparison.OrdinalIgnoreCase) || combined.Contains("demand", StringComparison.OrdinalIgnoreCase)) &&
                               (combined.Contains("EventLog", StringComparison.OrdinalIgnoreCase) || combined.Contains("WinDefend", StringComparison.OrdinalIgnoreCase) ||
                                combined.Contains("Sysmon", StringComparison.OrdinalIgnoreCase) || combined.Contains("MpsSvc", StringComparison.OrdinalIgnoreCase)) &&
                               IsOn("WLMM-065"):
                    return Alert("WLMM-065", ev, combined);
                case 2003 when isFirewall && IsOn("WLMM-073"): return Alert("WLMM-073", ev, ev.Message);
                case 2004 or 2005 or 2006 or 2033 when isFirewall && IsOn("WLMM-018"): return Alert("WLMM-018", ev, ev.Message);
                case 8004 or 8007 or 8022 or 8025 when ch.Contains("AppLocker", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-074"): return Alert("WLMM-074", ev, ev.Message);
                case 3004 or 3033 or 3077 when ch.Contains("CodeIntegrity", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-074"): return Alert("WLMM-074", ev, ev.Message);
                case 1149 when ch.Contains("RemoteConnectionManager", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-028"): return Alert("WLMM-028", ev, ev.Message);
                case 25 when ch.Contains("LocalSessionManager", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-029"): return Alert("WLMM-029", ev, ev.Message);
                case 6 or 91 or 169 when ch.Contains("WinRM", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-030"): return Alert("WLMM-030", ev, ev.Message);
                case 3000 or 1009 when ch.Contains("SMBServer", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-031"): return Alert("WLMM-031", ev, ev.Message);
                case 5140 or 5145 when (combined.Contains("ADMIN$", StringComparison.OrdinalIgnoreCase) || combined.Contains("C$", StringComparison.OrdinalIgnoreCase) ||
                                        combined.Contains("IPC$", StringComparison.OrdinalIgnoreCase) || combined.Contains("SYSVOL", StringComparison.OrdinalIgnoreCase)) && IsOn("WLMM-032"):
                    return Alert("WLMM-032", ev, combined);
                case 4 when ch.Contains("OpenSSH", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-033"): return Alert("WLMM-033", ev, ev.Message);
                case 3 or 59 or 60 when ch.Contains("Bits-Client", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-055"): return Alert("WLMM-055", ev, ev.Message);
                case 4769 when (combined.Contains("0x17", StringComparison.OrdinalIgnoreCase) || combined.Contains("TicketEncryptionType=0x17", StringComparison.OrdinalIgnoreCase)) &&
                               !combined.Contains("krbtgt", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-086"):
                    return Alert("WLMM-086", ev, combined);
                case 4768 when (combined.Contains("PreAuthType=0", StringComparison.OrdinalIgnoreCase) || combined.Contains("PreAuthType: 0", StringComparison.OrdinalIgnoreCase)) && IsOn("WLMM-087"):
                    return Alert("WLMM-087", ev, combined);
                case 4662 when DcsyncRegex().IsMatch(combined) && IsOn("WLMM-092"): return Alert("WLMM-092", ev, combined);
                case 5136 when GpoDelegationRegex().IsMatch(combined) && IsOn("WLMM-121"): return Alert("WLMM-121", ev, combined);
                case 4886 or 4887 or 4898 when ch.Contains("CertificationAuthority", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-120"): return Alert("WLMM-120", ev, ev.Message);
                case 541 or 542 or 544 when ch.Contains("DNS Server", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-123"): return Alert("WLMM-123", ev, ev.Message);
                case 10 or 14 or 15 or 1046 when ch.Contains("DHCP", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-123"): return Alert("WLMM-123", ev, ev.Message);
                case 1135 or 1205 or 1230 when ch.Contains("FailoverClustering", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-124"): return Alert("WLMM-124", ev, ev.Message);
            }
        }

        // ── 2. Stateful Authentication & Attack Correlations ──
        if (id == 4625)
        {
            var key = string.IsNullOrWhiteSpace(ev.IpAddress) ? ev.SourceName : ev.IpAddress;

            // Track distinct targeted usernames FIRST so password spraying (WLMM-095) isn't shadowed by brute-force (WLMM-008)
            if (!string.IsNullOrWhiteSpace(ev.User) && IsOn("WLMM-095"))
            {
                if (_sprayTracker.Count > MaxTrackerKeys) _sprayTracker.Clear();
                var sp = _sprayTracker.GetOrAdd(key, _ => []);
                lock (sp)
                {
                    var cutoff = ev.TimestampUtc.AddMinutes(-3);
                    sp.RemoveAll(x => x.Ts < cutoff);
                    sp.Add((ev.TimestampUtc, ev.User));
                    var distinctUsers = sp.Select(x => x.User).Distinct(StringComparer.OrdinalIgnoreCase).Count();
                    if (distinctUsers >= 5)
                    {
                        sp.Clear();
                        SetBoundedDate(_recentBruteForceSource, key, ev.TimestampUtc);
                        return Alert("WLMM-095", ev, $"Password spraying detected: {distinctUsers} distinct accounts targeted within 3m from {key}.");
                    }
                }
            }

            var list = GetBoundedList(_bruteForceTracker, key);
            lock (list)
            {
                var cutoff = ev.TimestampUtc.AddMinutes(-2);
                list.RemoveAll(t => t < cutoff);
                list.Add(ev.TimestampUtc);
                if (list.Count >= 3)
                    SetBoundedDate(_recentBruteForceSource, key, ev.TimestampUtc);
                if (list.Count >= 5 && IsOn("WLMM-008"))
                {
                    list.Clear();
                    return Alert("WLMM-008", ev, $"Brute-force threshold hit (5+ failed logons in 2m) from {key}.");
                }
            }
        }

        if (id == 4624)
        {
            var key = string.IsNullOrWhiteSpace(ev.IpAddress) ? ev.SourceName : ev.IpAddress;
            if (IsOn("WLMM-024") && _recentBruteForceSource.TryGetValue(key, out var lastFail) && (ev.TimestampUtc - lastFail).TotalMinutes <= 10)
            {
                _recentBruteForceSource.TryRemove(key, out _);
                return Alert("WLMM-024", ev, $"Successful logon for '{ev.User}' from {key} within 10m of repeated Event 4625 failures.");
            }
            if (IsOn("WLMM-026") &&
                (combined.Contains("LogonType=10", StringComparison.OrdinalIgnoreCase) || combined.Contains("LogonType: 10", StringComparison.OrdinalIgnoreCase)) &&
                !string.IsNullOrWhiteSpace(ev.IpAddress) && ev.IpAddress is not ("-" or "::1" or "127.0.0.1"))
            {
                return Alert("WLMM-026", ev, $"External RDP Logon (Type 10) for '{ev.User}' from {ev.IpAddress}.");
            }
        }

        // ── 3. Deep Payload Decoder / Entropy / Obfuscation (WLMM-023) ──
        if (IsOn("WLMM-023"))
        {
            var dec = LogIntelligenceEngine.AnalyzePayload(ev);
            if (dec is not null && dec.RiskLevel is "Critical" or "High")
                return Alert("WLMM-023", ev, $"{dec.EncodingType} ({dec.Flags}, H={dec.ShannonEntropy:0.00}): {dec.DecodedText}");
        }

        // ── 4. User-Writable Path Execution (WLMM-025) ──
        if (!string.IsNullOrWhiteSpace(ev.ProcessName) && WritablePathRegex().IsMatch(ev.ProcessName) && IsOn("WLMM-025"))
            return Alert("WLMM-025", ev, $"{ev.ProcessName} executed by '{ev.User}'. Cmd: {ev.CommandLine}");

        // ── 4b. Tracking DB GeoIP / Threat Intel / Beaconing / Impossible Travel Rules (WLMM-126 – WLMM-145) ──
        if (ev.IsNetworkEvent)
        {
            var extIp = !string.IsNullOrEmpty(ev.DestIp) ? ev.DestIp : ev.IpAddress;
            if (CloudMetadataSsrfRegex().IsMatch(combined) && IsOn("WLMM-144"))
                return Alert("WLMM-144", ev, $"Cloud metadata SSRF reference detected: {combined}");

            if (ev.IpRiskLabel is "CRITICAL" or "HIGH" or "ELEVATED" or "LOW" && !string.IsNullOrEmpty(extIp))
            {
                if (ev.GeoSummary.Contains("[Feodo-C2]", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-152"))
                    return Alert("WLMM-152", ev, $"{extIp} · {ev.GeoSummary} · {ev.ProxyThreat} | {ev.Message}");

                if (ev.GeoSummary.Contains("[DROP:", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-126"))
                    return Alert("WLMM-126", ev, $"{extIp} · {ev.GeoSummary} · {ev.AsnInfo} | {ev.Message}");

                if (ev.ProxyThreat.Contains("C2:", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-146"))
                    return Alert("WLMM-146", ev, $"{extIp} · {ev.GeoSummary} · {ev.ProxyThreat} | {ev.Message}");

                if (ev.GeoSummary.Contains("[ASN-DROP]", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-154"))
                    return Alert("WLMM-154", ev, $"{extIp} · {ev.GeoSummary} · {ev.AsnInfo} | {ev.Message}");

                if (ev.ProxyThreat.Contains("FireHOL", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-147"))
                    return Alert("WLMM-147", ev, $"{extIp} · {ev.GeoSummary} · {ev.ProxyThreat} | {ev.Message}");

                if ((ev.GeoSummary.Contains("[CINS-Army]", StringComparison.OrdinalIgnoreCase) ||
                     ev.GeoSummary.Contains("[ET-Compromised]", StringComparison.OrdinalIgnoreCase) ||
                     ev.GeoSummary.Contains("[DShield", StringComparison.OrdinalIgnoreCase) ||
                     ev.GeoSummary.Contains("[GreenSnow]", StringComparison.OrdinalIgnoreCase) ||
                     ev.GeoSummary.Contains("[Blocklist.de]", StringComparison.OrdinalIgnoreCase)) && IsOn("WLMM-153"))
                    return Alert("WLMM-153", ev, $"{extIp} · {ev.GeoSummary} · {ev.AsnInfo} | {ev.Message}");

                if (ev.ProxyThreat.Contains("Scanner:", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-151"))
                    return Alert("WLMM-151", ev, $"{extIp} · {ev.GeoSummary} · {ev.ProxyThreat} | {ev.Message}");

                if (!string.IsNullOrEmpty(ev.ProcessName) && LolbinProcPathRegex().IsMatch(ev.ProcessName) && ev.IpRiskScore >= 45 && IsOn("WLMM-145"))
                    return Alert("WLMM-145", ev, $"{ev.ProcessName} -> {extIp} ({ev.GeoSummary}, Risk={ev.IpRiskScore}/100)");

                if (ev.ProxyThreat.Contains("IPsum(", StringComparison.OrdinalIgnoreCase))
                {
                    int idx = ev.ProxyThreat.IndexOf("IPsum(", StringComparison.OrdinalIgnoreCase) + 6;
                    int end = ev.ProxyThreat.IndexOf(')', idx);
                    int score = (end > idx && int.TryParse(ev.ProxyThreat.AsSpan(idx, end - idx), out var s)) ? s : 0;
                    if (score >= 4 && IsOn("WLMM-127"))
                        return Alert("WLMM-127", ev, $"{extIp} · {ev.GeoSummary} · {ev.ProxyThreat} | {ev.Message}");
                    if (ev.ProxyThreat.Contains("TOR", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-129"))
                        return Alert("WLMM-129", ev, $"{extIp} · {ev.GeoSummary} · {ev.AsnInfo}");
                    if (score is 2 or 3 && IsOn("WLMM-128"))
                        return Alert("WLMM-128", ev, $"{extIp} · {ev.GeoSummary} · {ev.ProxyThreat} | {ev.Message}");
                }

                if (ev.ProxyThreat.Contains("TOR", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-129"))
                    return Alert("WLMM-129", ev, $"{extIp} · {ev.GeoSummary} · {ev.AsnInfo}");

                if (id is 4624 or 1149 or 4 && (ev.Port is 3389 or 445 or 5985 or 5986) && IsOn("WLMM-137"))
                    return Alert("WLMM-137", ev, $"Public IP {extIp} ({ev.GeoSummary}) accessed port {ev.Port}");

                if (id is 4624 or 1149 or 4 && ev.ProxyThreat.Contains("DCH", StringComparison.OrdinalIgnoreCase) && IsOn("WLMM-131"))
                    return Alert("WLMM-131", ev, $"Hosting ASN auth from {extIp} ({ev.GeoSummary}, {ev.AsnInfo})");

                if (TrackingDb is not null)
                {
                    var geo = TrackingDb.Lookup(extIp);
                    if (id == 4624 && !string.IsNullOrWhiteSpace(ev.User))
                    {
                        var (imp, newC, km, kmh, prevLoc) = TrackingDb.TrackUserGeo(ev.User, geo, ev.TimestampUtc);
                        if (imp && IsOn("WLMM-133"))
                            return Alert("WLMM-133", ev, $"User '{ev.User}': {prevLoc} -> {geo.GeoSummary} ({km:0} km at {kmh:0} km/h)");
                        if (newC && IsOn("WLMM-138"))
                            return Alert("WLMM-138", ev, $"User '{ev.User}' new country: {geo.GeoSummary} (prior: {prevLoc})");
                    }
                    if (id == 4625 && !string.IsNullOrWhiteSpace(ev.User) && TrackingDb.TrackCredentialStuffing(ev.User, extIp) && IsOn("WLMM-143"))
                        return Alert("WLMM-143", ev, $"User '{ev.User}' targeted by 4+ distinct IPs (latest: {extIp} · {geo.GeoSummary})");

                    if (ev.Port is int p && p > 0 && TrackingDb.TrackPortScan(extIp, p, ev.TimestampUtc) && IsOn("WLMM-136"))
                        return Alert("WLMM-136", ev, $"Scanner {extIp} ({geo.GeoSummary}) probed 10+ ports within 60s");

                    var srcKey = !string.IsNullOrEmpty(ev.ProcessName) ? ev.ProcessName : ev.SourceName;
                    var (beacon, avgSec, cv) = TrackingDb.TrackBeacon(srcKey, extIp, ev.TimestampUtc);
                    if (beacon && IsOn("WLMM-132"))
                        return Alert("WLMM-132", ev, $"{srcKey} -> {extIp} ({geo.GeoSummary}) avg={avgSec:0.0}s CV={cv:0.00}");

                    if (TrackingDb.TrackOutboundBurst(extIp, ev.TimestampUtc) && IsOn("WLMM-139"))
                        return Alert("WLMM-139", ev, $"40+ hits/60s to {extIp} ({geo.GeoSummary}, {geo.AsnOrg})");
                }

                if (ev.ProxyThreat.Contains("VPN", StringComparison.OrdinalIgnoreCase) ||
                    ev.ProxyThreat.Contains("PUB", StringComparison.OrdinalIgnoreCase) ||
                    ev.ProxyThreat.Contains("WEB", StringComparison.OrdinalIgnoreCase))
                {
                    if (IsOn("WLMM-130")) return Alert("WLMM-130", ev, $"{extIp} · {ev.GeoSummary} · {ev.ProxyThreat}");
                }
            }

            if (id == 3 && isSysmon && !string.IsNullOrEmpty(ev.ProcessName) &&
                ev.Port is int outPort && outPort is not (53 or 80 or 123 or 443 or 8080) &&
                (ev.ProcessName.Contains("\\Windows\\System32\\", StringComparison.OrdinalIgnoreCase) || LolbinProcPathRegex().IsMatch(ev.ProcessName)) &&
                ev.IpRiskLabel is "CRITICAL" or "HIGH" or "ELEVATED" or "LOW" && IsOn("WLMM-135"))
                return Alert("WLMM-135", ev, $"{ev.ProcessName} -> {extIp}:{outPort} ({ev.GeoSummary})");

            if (id == 22 && isSysmon && IsOn("WLMM-134"))
            {
                var dm = DnsTunnelSubdomainRegex().Match(combined);
                if (dm.Success && LogIntelligenceEngine.ComputeShannonEntropy(dm.Value.Split('.')[0]) >= 3.8)
                    return Alert("WLMM-134", ev, $"High-entropy DNS query: {dm.Value}");
            }
        }

        // ── 4c. signature-base Known-Bad File Hash Check (WLMM-150) & DNS-Client TIF/Maltrail Check (WLMM-148) ──
        if (Corpus is not null && IsOn("WLMM-150") && combined.Length >= 32 &&
            (combined.Contains("Hashes", StringComparison.OrdinalIgnoreCase) ||
             combined.Contains("SHA256", StringComparison.OrdinalIgnoreCase) ||
             combined.Contains("MD5=", StringComparison.OrdinalIgnoreCase)) &&
            Corpus.IsKnownBadHash(combined))
        {
            return Alert("WLMM-150", ev, combined);
        }
        if ((IsOn("WLMM-155") || IsOn("WLMM-148")) && ch.Contains("DNS-Client", StringComparison.OrdinalIgnoreCase))
        {
            var qm = DnsQueryNameRegex().Match(combined);
            if (qm.Success)
            {
                var qDom = qm.Groups[1].Value;
                var phishHit = IsOn("WLMM-155") ? TrackingDb?.FindPhishOrUrlhausDomain(qDom) : null;
                if (phishHit is not null)
                    return Alert("WLMM-155", ev, $"Phishing/Malware DNS query '{qDom}' matched '{phishHit}' (OpenPhish / URLhaus).");
                if (IsOn("WLMM-148"))
                {
                    var tifHit = TrackingDb?.FindHageziMaliciousDomain(qDom);
                    var badHit = tifHit ?? Corpus?.FindBadDomain(qDom);
                    if (badHit is not null)
                        return Alert("WLMM-148", ev, $"Malicious DNS query '{qDom}' matched '{badHit}' ({(tifHit is not null ? "Hagezi TIF" : "Maltrail/signature-base")}).");
                }
            }
        }
        if (Corpus is not null && IsOn("WLMM-156") && (id is 1 or 4688))
        {
            var rmmHit = Corpus.MatchLolRmm(!string.IsNullOrEmpty(ev.ProcessName) ? ev.ProcessName : combined);
            if (rmmHit is not null)
                return Alert("WLMM-156", ev, $"LOLRMM tool detected: {rmmHit.Name} ({rmmHit.Category}) · {ev.ProcessName} | {rmmHit.Website}");
        }
        if (TrackingDb is not null && IsOn("WLMM-158") && combined.Length >= 36 && combined.Contains("ja3", StringComparison.OrdinalIgnoreCase))
        {
            var jm = Ja3FieldRegex().Match(combined);
            if (jm.Success && TrackingDb.LookupJa3(jm.Groups[1].Value) is { } reason)
                return Alert("WLMM-158", ev, $"Malicious JA3 '{jm.Groups[1].Value}' matched Abuse.ch SSLBL ({reason}). | {ev.Message}");
        }
        if (Corpus is not null && IsOn("WLMM-159") && combined.Length >= 10 &&
            (id is 1 or 4688 or 4104 or 4103 or 7045 || isFileArt))
        {
            var kwHit = Corpus.MatchHuntKeyword(combined);
            if (kwHit is not null)
                return Alert("WLMM-159", ev, $"ThreatHunting-Keywords hit '{kwHit.Keyword}' (Tool={kwHit.Tool}, Cat={kwHit.Category}, Sev={kwHit.SeverityScore}, MITRE={kwHit.MitreId}) | {combined}");
        }

        // ── 5. Content & Regex Rules (Priority-ordered Critical → High → Medium; fast-gated on length) ──
        if (combined.Length >= 4)
        {
            // Critical Threat Signatures
            if (CredDumpRegex().IsMatch(combined) && IsOn("WLMM-005")) return Alert("WLMM-005", ev, combined);
            if (RansomRecoveryRegex().IsMatch(combined) && IsOn("WLMM-006")) return Alert("WLMM-006", ev, combined);
            if (RansomExtRegex().IsMatch(combined) && IsOn("WLMM-116")) return Alert("WLMM-116", ev, combined);
            if (DiskWipeRegex().IsMatch(combined) && IsOn("WLMM-117")) return Alert("WLMM-117", ev, combined);
            if (RansomSvcStopRegex().IsMatch(combined) && IsOn("WLMM-118")) return Alert("WLMM-118", ev, combined);
            if (DcsyncRegex().IsMatch(combined) && IsOn("WLMM-092")) return Alert("WLMM-092", ev, combined);
            if (NtlmRelayRegex().IsMatch(combined) && IsOn("WLMM-093")) return Alert("WLMM-093", ev, combined);
            if (KerbForgeryRegex().IsMatch(combined) && IsOn("WLMM-088")) return Alert("WLMM-088", ev, combined);
            if (ClickFixRegex().IsMatch(combined) && IsOn("WLMM-140")) return Alert("WLMM-140", ev, combined);
            if (ContainerEscapeRegex().IsMatch(combined) && IsOn("WLMM-142")) return Alert("WLMM-142", ev, combined);
            if (MfaFatigueRegex().IsMatch(combined) && IsOn("WLMM-141")) return Alert("WLMM-141", ev, combined);
            if (CloudMetadataSsrfRegex().IsMatch(combined) && IsOn("WLMM-144")) return Alert("WLMM-144", ev, combined);
            // Exclude routine built-in SYSTEM / LOCAL SERVICE / NETWORK SERVICE Event 4672 privilege-list noise!
            var isRoutine4672 = id == 4672 && (
                combined.Contains("S-1-5-18", StringComparison.OrdinalIgnoreCase) ||
                combined.Contains("S-1-5-19", StringComparison.OrdinalIgnoreCase) ||
                combined.Contains("S-1-5-20", StringComparison.OrdinalIgnoreCase) ||
                ev.User is "SYSTEM" or "LOCAL SERVICE" or "NETWORK SERVICE");
            if (!isRoutine4672 && PotatoEscRegex().IsMatch(combined) && IsOn("WLMM-063")) return Alert("WLMM-063", ev, combined);
            if (ByovdDriverRegex().IsMatch(combined) && IsOn("WLMM-064")) return Alert("WLMM-064", ev, combined);
            if (AmsiBypassRegex().IsMatch(combined) && IsOn("WLMM-037")) return Alert("WLMM-037", ev, combined);
            if (LogClearCmdRegex().IsMatch(combined) && IsOn("WLMM-069")) return Alert("WLMM-069", ev, combined);
            if (DefenderExclusionRegex().IsMatch(combined) && IsOn("WLMM-071")) return Alert("WLMM-071", ev, combined);
            if (DefenderDisableCmdRegex().IsMatch(combined) && IsOn("WLMM-072")) return Alert("WLMM-072", ev, combined);
            if (AntiForensicsRegex().IsMatch(combined) && IsOn("WLMM-080")) return Alert("WLMM-080", ev, combined);
            if (InjectionApiRegex().IsMatch(combined) && IsOn("WLMM-082")) return Alert("WLMM-082", ev, combined);
            if (ReverseShellC2Regex().IsMatch(combined) && IsOn("WLMM-107")) return Alert("WLMM-107", ev, combined);
            if (WebShellLog4jRegex().IsMatch(combined) && IsOn("WLMM-122")) return Alert("WLMM-122", ev, combined);
            if (WinlogonHijackRegex().IsMatch(combined) && IsOn("WLMM-050")) return Alert("WLMM-050", ev, combined);
            if (AccessibilityBackdoorRegex().IsMatch(combined) && IsOn("WLMM-054")) return Alert("WLMM-054", ev, combined);
            if (OfficeSpawnRegex().IsMatch(combined) && IsOn("WLMM-034")) return Alert("WLMM-034", ev, combined);

            // High Threat Signatures
            if (PsEncodedRegex().IsMatch(combined) && IsOn("WLMM-003")) return Alert("WLMM-003", ev, combined);
            if (PsDowngradeRegex().IsMatch(combined) && IsOn("WLMM-036")) return Alert("WLMM-036", ev, combined);
            if ((ev.Category == "PowerShell" || combined.Contains("powershell", StringComparison.OrdinalIgnoreCase)) &&
                PsSuspiciousRegex().IsMatch(combined) && IsOn("WLMM-004"))
                return Alert("WLMM-004", ev, combined);
            if ((LolbinAbuseRegex().IsMatch(combined) ||
                 ((combined.Contains("certutil", StringComparison.OrdinalIgnoreCase) ||
                   combined.Contains("mshta", StringComparison.OrdinalIgnoreCase) ||
                   combined.Contains("regsvr32", StringComparison.OrdinalIgnoreCase) ||
                   combined.Contains("rundll32", StringComparison.OrdinalIgnoreCase)) &&
                  (combined.Contains("http", StringComparison.OrdinalIgnoreCase) || combined.Contains("javascript", StringComparison.OrdinalIgnoreCase)))) &&
                IsOn("WLMM-007"))
                return Alert("WLMM-007", ev, combined);
            if (isFileArt && WebAttackRegex().IsMatch(combined) && IsOn("WLMM-020")) return Alert("WLMM-020", ev, combined);
            if (BrowserPdfSpawnRegex().IsMatch(combined) && IsOn("WLMM-035")) return Alert("WLMM-035", ev, combined);
            if (EtwClmTamperRegex().IsMatch(combined) && IsOn("WLMM-038")) return Alert("WLMM-038", ev, combined);
            if (MshtaRegex().IsMatch(combined) && IsOn("WLMM-040")) return Alert("WLMM-040", ev, combined);
            if (MsiexecRemoteRegex().IsMatch(combined) && IsOn("WLMM-041")) return Alert("WLMM-041", ev, combined);
            if (DotNetLolbinRegex().IsMatch(combined) && IsOn("WLMM-042")) return Alert("WLMM-042", ev, combined);
            if (CmdObfuscationRegex().IsMatch(combined) && IsOn("WLMM-045")) return Alert("WLMM-045", ev, combined);
            if (WmicExecRegex().IsMatch(combined) && IsOn("WLMM-046")) return Alert("WLMM-046", ev, combined);
            if (InterpreterOneLinerRegex().IsMatch(combined) && IsOn("WLMM-047")) return Alert("WLMM-047", ev, combined);
            if (RunKeyPersistRegex().IsMatch(combined) && IsOn("WLMM-049")) return Alert("WLMM-049", ev, combined);
            if (IfeoHijackRegex().IsMatch(combined) && IsOn("WLMM-051")) return Alert("WLMM-051", ev, combined);
            if (AppInitComRegex().IsMatch(combined) && IsOn("WLMM-052")) return Alert("WLMM-052", ev, combined);
            if (StartupFolderRegex().IsMatch(combined) && IsOn("WLMM-053")) return Alert("WLMM-053", ev, combined);
            if (SchtasksCreateRegex().IsMatch(combined) && IsOn("WLMM-056")) return Alert("WLMM-056", ev, combined);
            if (ServiceBinPathRegex().IsMatch(combined) && IsOn("WLMM-057")) return Alert("WLMM-057", ev, combined);
            if (NetshHelperRegex().IsMatch(combined) && IsOn("WLMM-058")) return Alert("WLMM-058", ev, combined);
            if (PrintMonitorRegex().IsMatch(combined) && IsOn("WLMM-061")) return Alert("WLMM-061", ev, combined);
            if (UacBypassRegex().IsMatch(combined) && IsOn("WLMM-062")) return Alert("WLMM-062", ev, combined);
            if (FirewallOffRegex().IsMatch(combined) && IsOn("WLMM-073")) return Alert("WLMM-073", ev, combined);
            if (HiddenSafebootRegex().IsMatch(combined) && IsOn("WLMM-079")) return Alert("WLMM-079", ev, combined);
            if (VaultDpapiRegex().IsMatch(combined) && IsOn("WLMM-089")) return Alert("WLMM-089", ev, combined);
            if (BrowserCredRegex().IsMatch(combined) && IsOn("WLMM-090")) return Alert("WLMM-090", ev, combined);
            if (CredFileHuntRegex().IsMatch(combined) && IsOn("WLMM-091")) return Alert("WLMM-091", ev, combined);
            if (KeylogScreenRegex().IsMatch(combined) && IsOn("WLMM-094")) return Alert("WLMM-094", ev, combined);
            if (AdEnumRegex().IsMatch(combined) && IsOn("WLMM-096")) return Alert("WLMM-096", ev, combined);
            if (PsexecLateralRegex().IsMatch(combined) && IsOn("WLMM-098")) return Alert("WLMM-098", ev, combined);
            if (RdpShadowPortProxyRegex().IsMatch(combined) && IsOn("WLMM-100")) return Alert("WLMM-100", ev, combined);
            if (DcomLateralRegex().IsMatch(combined) && IsOn("WLMM-101")) return Alert("WLMM-101", ev, combined);
            if (WinrmTamperRegex().IsMatch(combined) && IsOn("WLMM-102")) return Alert("WLMM-102", ev, combined);
            if (RemoteSvcTaskRegex().IsMatch(combined) && IsOn("WLMM-104")) return Alert("WLMM-104", ev, combined);
            if (CloudExfilRegex().IsMatch(combined) && IsOn("WLMM-109")) return Alert("WLMM-109", ev, combined);
            if (ProxyTunnelRegex().IsMatch(combined) && IsOn("WLMM-111")) return Alert("WLMM-111", ev, combined);
            if (WebhookExfilRegex().IsMatch(combined) && IsOn("WLMM-112")) return Alert("WLMM-112", ev, combined);
            if (HostsFileRegex().IsMatch(combined) && IsOn("WLMM-113")) return Alert("WLMM-113", ev, combined);
            if (AdcsAbuseRegex().IsMatch(combined) && IsOn("WLMM-120")) return Alert("WLMM-120", ev, combined);
            if (GpoDelegationRegex().IsMatch(combined) && IsOn("WLMM-121")) return Alert("WLMM-121", ev, combined);
            if (isFileArt && DbContainerAbuseRegex().IsMatch(combined) && IsOn("WLMM-125")) return Alert("WLMM-125", ev, combined);

            // Medium Threat Signatures
            if (ScriptHostRegex().IsMatch(combined) && IsOn("WLMM-039")) return Alert("WLMM-039", ev, combined);
            if (ProxyExecLolbinRegex().IsMatch(combined) && IsOn("WLMM-043")) return Alert("WLMM-043", ev, combined);
            if (IngressDownloadRegex().IsMatch(combined) && IsOn("WLMM-044")) return Alert("WLMM-044", ev, combined);
            if (WslExecRegex().IsMatch(combined) && IsOn("WLMM-048")) return Alert("WLMM-048", ev, combined);
            if (PsProfileRegex().IsMatch(combined) && IsOn("WLMM-060")) return Alert("WLMM-060", ev, combined);
            if (PsHistoryTamperRegex().IsMatch(combined) && IsOn("WLMM-084")) return Alert("WLMM-084", ev, combined);
            if (NetReconRegex().IsMatch(combined) && IsOn("WLMM-097")) return Alert("WLMM-097", ev, combined);
            if (AvEnumRegex().IsMatch(combined) && IsOn("WLMM-103")) return Alert("WLMM-103", ev, combined);
            if (DataStagingRegex().IsMatch(combined) && IsOn("WLMM-105")) return Alert("WLMM-105", ev, combined);
            if (RmmToolRegex().IsMatch(combined) && IsOn("WLMM-108")) return Alert("WLMM-108", ev, combined);
            if (isFirewall && FirewallHighRiskDropRegex().IsMatch(combined) && IsOn("WLMM-114")) return Alert("WLMM-114", ev, combined);
            if (ch.Contains("DNS-Client", StringComparison.OrdinalIgnoreCase) && SuspiciousDnsRegex().IsMatch(combined) && IsOn("WLMM-106")) return Alert("WLMM-106", ev, combined);
            if (ch.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase) && ev.Severity is "Critical" or "Error" && IsOn("WLMM-124")) return Alert("WLMM-124", ev, combined);
        }

        // ── 6. Critical Burst Check (WLMM-021) ──
        if (ev.Severity == "Critical" && IsOn("WLMM-021"))
        {
            var list = GetBoundedList(_ransomwareTracker, ev.SourceName);
            lock (list)
            {
                var cutoff = ev.TimestampUtc.AddMinutes(-1);
                list.RemoveAll(t => t < cutoff);
                list.Add(ev.TimestampUtc);
                if (list.Count >= 4)
                {
                    list.Clear();
                    return Alert("WLMM-021", ev, $"4+ Critical events in 60s on {ev.SourceName}: {ev.Message}");
                }
            }
        }

        return null;
    }

    private static List<DateTimeOffset> GetBoundedList(ConcurrentDictionary<string, List<DateTimeOffset>> dict, string key)
    {
        if (dict.Count > MaxTrackerKeys) dict.Clear();
        return dict.GetOrAdd(key, _ => []);
    }

    private static void SetBoundedDate(ConcurrentDictionary<string, DateTimeOffset> dict, string key, DateTimeOffset val)
    {
        if (dict.Count > MaxTrackerKeys) dict.Clear();
        dict[key] = val;
    }

    private bool IsOn(string ruleId) => _ruleStates.TryGetValue(ruleId, out var on) && on;

    private ThreatAlert Alert(string ruleId, UnifiedLogEvent ev, string evidence)
    {
        var def = _ruleById[ruleId];
        var kev = Corpus?.MatchCisaKevInText(evidence);
        var fullEvidence = kev is not null
            ? $"[CISA KEV: {kev.CveId} · {kev.VendorProject} {kev.Product} · Ransomware={(kev.KnownRansomware ? "KNOWN" : "Unknown")}] {evidence}"
            : evidence;
        return new ThreatAlert
        {
            Id = $"alt_{Guid.NewGuid():N}"[..16],
            RuleId = def.RuleId,
            Title = def.Title,
            Description = def.Description,
            Severity = kev is { KnownRansomware: true } ? "Critical" : def.Severity,
            MitreTactic = def.MitreTactic,
            MitreTechnique = def.MitreTechnique,
            DetectedUtc = ev.TimestampUtc,
            LastSeenUtc = ev.TimestampUtc,
            TriggerEventSeq = ev.Seq,
            SourceName = ev.SourceName,
            EventId = ev.EventId,
            Evidence = fullEvidence.Length > 650 ? fullEvidence[..650] + "…" : fullEvidence,
            Recommendation = def.Recommendation,
            CountryCode = ev.CountryCode,
            DestIp = ev.DestIp
        };
    }

    [GeneratedRegex(@"([a-zA-Z0-9_\-.]+\.dll)", RegexOptions.IgnoreCase)]
    private static partial Regex ImageLoadedDllRegex();

    [GeneratedRegex(@"\bja3s?(?:_hash)?\s*[:=]\s*[""']?([0-9a-fA-F]{32})\b", RegexOptions.IgnoreCase)]
    private static partial Regex Ja3FieldRegex();

    private static ThreatRuleDefinition NewRule(string id, string title, string sev, string tactic, string tech, string desc, string rec, string match) => new()
    {
        RuleId = id, Title = title, Severity = sev, MitreTactic = tactic, MitreTechnique = tech,
        Description = desc, Recommendation = rec, MatchSummary = match, Enabled = true
    };
}
