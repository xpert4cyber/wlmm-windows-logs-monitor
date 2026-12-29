using System.Diagnostics;
using System.Text.Json;
using Microsoft.Win32;

namespace Wlm.Backend;

public sealed class TelemetryPostureService
{
    private readonly WlmState _state;
    private readonly EnterpriseTelemetryEngine _engine;
    private readonly string _scriptPath;
    private readonly object _runLock = new();
    private bool _isRunning;

    public bool IsEngineRunning => _isRunning;
    public string ScriptPath => _scriptPath;
    public EnterpriseTelemetryEngine Engine => _engine;

    public TelemetryPostureService(WlmState state)
    {
        _state = state;
        _engine = new EnterpriseTelemetryEngine(state);
        _scriptPath = "Embedded://WLMM-Enterprise-Telemetry-Engine.ps1";
    }

    public string GetEmbeddedScriptText() => EmbeddedTelemetryScript.PowerShellSource;
    public string GetEmbeddedSysmonXml() => EmbeddedSysmonConfig.Xml;

    public List<ScriptAuditFinding> GetScriptAuditFindings() =>
    [
        new()
        {
            Id = "AUDIT-01",
            Severity = "Critical",
            Area = "Event Log Retention (/rt:true)",
            OriginalIssue = "Original script set `wevtutil sl Security|System|Application /rt:true` without auto-backup. On Windows, `/rt:true` STOPS logging once full (silent blind spot or BSOD if CrashOnAuditFail=1).",
            FixedStrategy = "Defaults to safe Circular FIFO (`/rt:false /ab:false`) with disk-space-aware tiered max sizes (up to 1 GB), plus opt-in `ArchiveWhenFull` (`/rt:true /ab:true`) and WLMM automated archive backups."
        },
        new()
        {
            Id = "AUDIT-02",
            Severity = "Critical",
            Area = "PowerShell Transcript ACL Exposure",
            OriginalIssue = "Creating `C:\\PS_Transcripts` at drive root inherits read access for standard users, exposing plaintext secrets/passwords captured in transcripts (MITRE T1552.001).",
            FixedStrategy = "Stores transcripts in `%ProgramData%\\WLMM\\PS_Transcripts`, strips inherited ACLs via `WellKnownSidType` (`LocalSystemSid` / `BuiltinAdministratorsSid`), and works on every Windows UI language."
        },
        new()
        {
            Id = "AUDIT-03",
            Severity = "Critical",
            Area = "Supply-Chain Risk (Sysmon Download)",
            OriginalIssue = "Downloaded `Sysmon64.exe` and `sysmonconfig.xml` from GitHub `master` and executed immediately with Administrator rights without signature or hash validation.",
            FixedStrategy = "Supports offline local binary first; opt-in online install enforces TLS 1.2+, verifies Valid Microsoft Authenticode signature, logs SHA-256 hashes, validates XML with `DtdProcessing=Prohibit` (XXE-safe), and handles AMD64/ARM64."
        },
        new()
        {
            Id = "AUDIT-04",
            Severity = "High",
            Area = "Silent Failures & Fake [OK] Banners",
            OriginalIssue = "Global `$ErrorActionPreference='SilentlyContinue'` and ignored `$LASTEXITCODE` caused `try/catch` to never trigger on native CLI failures (`wevtutil`, `auditpol`, `netsh`, `reg`), printing fake `[OK]`.",
            FixedStrategy = "Explicitly verifies `$LASTEXITCODE -eq 0` on every native command, uses `-ErrorAction Stop` on cmdlets, tracks exact Applied/AlreadyOK/Skipped/N/A/Failed counters, and emits real structured JSON status."
        },
        new()
        {
            Id = "AUDIT-05",
            Severity = "High",
            Area = "Audit Policy Locale & GPO Overwrite",
            OriginalIssue = "Used English subcategory names (`auditpol /subcategory:\"Logon\"`) which break on non-English Windows, and omitted `SCENoApplyLegacyAuditPolicy=1` allowing legacy policy overwrites.",
            FixedStrategy = "Uses canonical Microsoft subcategory GUIDs (`{0CCE92xx-...}`) across 50 (+2 optional) subcategories with Win32 `AuditQuerySystemPolicy` P/Invoke (100% locale-independent) and enforces `SCENoApplyLegacyAuditPolicy=1`."
        },
        new()
        {
            Id = "AUDIT-06",
            Severity = "High",
            Area = "PowerShell Module Logging No-Op Bug",
            OriginalIssue = "Set `EnableModuleLogging=1` without creating `ModuleLogging\\ModuleNames\\* = *` — leaving PowerShell Module Logging (Event 4103) completely inactive.",
            FixedStrategy = "Configures `ModuleLogging\\ModuleNames\\* = *`, `EnableScriptBlockInvocationLogging=1`, and `EnableInvocationHeader=1` for complete forensic fidelity."
        },
        new()
        {
            Id = "AUDIT-07",
            Severity = "High",
            Area = "Blanket Operational Auto-Enable & Channel Names",
            OriginalIssue = "Included invalid channel names (`Microsoft-Windows-Kernel-General`, `Microsoft-Windows-TCPIP/Operational`) and blindly enabled ALL Operational/Admin channels without disk guards.",
            FixedStrategy = "Dynamically validates every channel against live `wevtutil el`, uses valid Windows channel names (adding WinRM, LSA, NTLM, Kerberos, PrintService, Security-Mitigations, Shell-Core, VHDMP), and guards sizes using free disk space."
        },
        new()
        {
            Id = "AUDIT-08",
            Severity = "High",
            Area = "Defender ASR Block Mode & Sample Consent",
            OriginalIssue = "Enabled only 4 ASR rules straight in `Enabled` (Block) mode (risking immediate app breakage) and forced automatic sample upload (`SubmitSamplesConsent=1`, potential DLP violation).",
            FixedStrategy = "Configures all 19 official ASR rules (incl. Ransomware, Safe-Mode Reboot & Server Webshell protection) defaulting safely to `AuditMode` (toggleable to Block), defaults `SubmitSamplesConsent=2` (Never auto-send without DLP approval), and handles Tamper Protection cleanly."
        },
        new()
        {
            Id = "AUDIT-09",
            Severity = "Medium",
            Area = "Firewall Log 4 MB Wrap-Around",
            OriginalIssue = "Enabled Firewall dropped+allowed logging while leaving default tiny 4 MB `pfirewall.log`, losing evidence within minutes under traffic.",
            FixedStrategy = "Sets `maxfilesize 32767` (32 MB maximum) and explicit path `%SystemRoot%\\System32\\LogFiles\\Firewall\\pfirewall.log`, making allowed connections opt-in."
        },
        new()
        {
            Id = "AUDIT-10",
            Severity = "Medium",
            Area = "No Rollback Snapshot",
            OriginalIssue = "One-way mutation script with no backup or undo capability.",
            FixedStrategy = "Captures full pre-change JSON snapshot + `auditpol /backup` CSV into `%ProgramData%\\WLMM\\Snapshots` enabling exact 1-click Rollback when Enterprise Toggle is switched OFF."
        }
    ];

    public static (string Label, bool IsServer, bool IsDomainController) DetectOsRole()
    {
        string prodType = "WinNT";
        string prodName = Environment.OSVersion.VersionString;
        string build = Environment.OSVersion.Version.Build.ToString();
        try
        {
            using var pt = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\ProductOptions", false);
            prodType = pt?.GetValue("ProductType")?.ToString() ?? "WinNT";
        }
        catch { }
        try
        {
            using var cv = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", false);
            var pn = cv?.GetValue("ProductName")?.ToString();
            var cb = cv?.GetValue("CurrentBuild")?.ToString();
            var dv = cv?.GetValue("DisplayVersion")?.ToString();
            if (!string.IsNullOrWhiteSpace(cb)) build = cb;
            if (!string.IsNullOrWhiteSpace(pn)) prodName = string.IsNullOrWhiteSpace(dv) ? pn : $"{pn} ({dv})";
        }
        catch { }

        bool isDc = prodType.Equals("LanmanNT", StringComparison.OrdinalIgnoreCase);
        bool isServer = isDc || prodType.Equals("ServerNT", StringComparison.OrdinalIgnoreCase);
        string role = isDc ? "Domain Controller" : (isServer ? "Member Server" : "Workstation");
        return ($"{prodName} · Build {build} · {role}", isServer, isDc);
    }

    public PostureSnapshot CollectPosture()
    {
        var checks = new List<PostureCheck>();

        // 1. Admin / Elevation
        checks.Add(new PostureCheck
        {
            Id = "SYS-UAC", Section = "Platform", Name = "WLMM Administrative Elevation",
            Status = _state.IsAdmin ? "Enabled" : "Warning", Severity = "High",
            CurrentValue = _state.IsAdmin ? "Administrator (Elevated)" : "Standard / Restricted Token",
            RecommendedValue = "Administrator (Elevated)",
            Detail = _state.IsAdmin ? "Full access to Security log, auditpol, Sysmon, and hardening actions." : "Relaunch WLMM as Administrator for Security Event Log and Enterprise Telemetry configuration.",
            Reference = "Windows UAC"
        });

        // 2. Registry Checks (readable by standard users!)
        checks.Add(CheckRegDword("REG-CMDLINE", "Process Auditing", "Process Command-Line Logging (Event 4688)",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit", "ProcessCreationIncludeCmdLine_Enabled", 1, "Critical", "CIS 18.10.3.1 / T1059"));
        checks.Add(CheckRegDword("REG-LEGACY", "Audit Policy", "Force Advanced Audit Policy (SCENoApplyLegacyAuditPolicy)",
            @"SYSTEM\CurrentControlSet\Control\Lsa", "SCENoApplyLegacyAuditPolicy", 1, "High", "CIS 2.3.2.1"));
        checks.Add(CheckRegDword("REG-SBL", "PowerShell Forensics", "Script Block Logging (Event 4104)",
            @"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging", 1, "Critical", "CIS 18.10.89.1 / T1059.001"));
        checks.Add(CheckRegDword("REG-SBLINV", "PowerShell Forensics", "Script Block Invocation Logging",
            @"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockInvocationLogging", 1, "Medium", "DFIR Best Practice"));
        checks.Add(CheckRegDword("REG-MOD", "PowerShell Forensics", "Module Logging Enabled (Event 4103)",
            @"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging", "EnableModuleLogging", 1, "High", "CIS 18.10.89.2"));
        checks.Add(CheckRegString("REG-MODALL", "PowerShell Forensics", "Module Logging Wildcard (*)",
            @"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames", "*", "*", "High", "Required for Event 4103"));
        checks.Add(CheckRegString("REG-MSI", "Installer Telemetry", "Windows Installer Verbose Logging (MSI)",
            @"SOFTWARE\Policies\Microsoft\Windows\Installer", "Logging", "voicewarmup", "Medium", "T1218.007 / MSI Forensics"));
        checks.Add(CheckRegDword("REG-TR", "PowerShell Forensics", "PowerShell Transcription Enabled",
            @"SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription", "EnableTranscripting", 1, "High", "DFIR Forensics"));
        checks.Add(CheckRegDword("REG-TRHDR", "PowerShell Forensics", "Transcription Invocation Headers",
            @"SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription", "EnableInvocationHeader", 1, "Medium", "Timeline Correlation"));

        // Transcript path check
        var trPath = ReadRegValue(@"SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription", "OutputDirectory")?.ToString() ?? "";
        var trSafe = !string.IsNullOrEmpty(trPath) && !trPath.Equals(@"C:\PS_Transcripts", StringComparison.OrdinalIgnoreCase);
        checks.Add(new PostureCheck
        {
            Id = "REG-TRPATH", Section = "PowerShell Forensics", Name = "Hardened Transcript Directory",
            Status = string.IsNullOrEmpty(trPath) ? "Disabled" : (trSafe ? "Enabled" : "Warning"),
            Severity = "High",
            CurrentValue = string.IsNullOrEmpty(trPath) ? "Not configured" : trPath,
            RecommendedValue = @"%ProgramData%\WLMM\PS_Transcripts (SYSTEM+Admins ACL)",
            Detail = trSafe ? "Located in non-public path." : (string.IsNullOrEmpty(trPath) ? "Transcription output path is unset." : "Root C:\\PS_Transcripts may expose plaintext secrets to standard users!"),
            Reference = "MITRE T1552.001"
        });

        // 3. Services (EventLog, Sysmon, AppIDSvc, Wecsvc, WinDefend)
        checks.Add(CheckService("SVC-EVTLOG", "Core Services", "Windows Event Log Service (EventLog)", "EventLog", "Critical"));
        checks.Add(CheckServiceAny("SVC-SYSMON", "Endpoint Telemetry", "Sysmon Driver / Service", ["Sysmon64", "Sysmon", "Sysmon64a"], "High", optionalIfAbsent: true));
        checks.Add(CheckService("SVC-DEFENDER", "Defender & AV", "Microsoft Defender Antivirus (WinDefend)", "WinDefend", "Critical"));
        checks.Add(CheckService("SVC-APPID", "Execution Control", "Application Identity / AppLocker (AppIDSvc)", "AppIDSvc", "Medium"));
        checks.Add(CheckService("SVC-WEC", "Collection", "Windows Event Collector (Wecsvc)", "Wecsvc", "Low", optionalIfAbsent: true));

        // 4. Key channel status from discovered state
        var sources = _state.GetSources();
        var sec = sources.FirstOrDefault(s => s.Name.Equals("Security", StringComparison.OrdinalIgnoreCase) && s.Kind == LogSourceKind.WindowsEventChannel);
        if (sec is not null)
        {
            checks.Add(new PostureCheck
            {
                Id = "CH-SEC", Section = "Event Channels", Name = "Security Event Channel",
                Status = !sec.Accessible ? "AccessDenied" : (sec.OsEnabled ? (sec.RetentionStopOnFull && !sec.AutoBackup ? "Warning" : "Enabled") : "Disabled"),
                Severity = "Critical",
                CurrentValue = !sec.Accessible ? "Access Denied" : $"Enabled={sec.OsEnabled}, Max={sec.MaxSizeBytes / (1024 * 1024)} MB, StopOnFull={sec.RetentionStopOnFull}",
                RecommendedValue = "Enabled=True, Max>=512 MB, StopOnFull=False (or AutoBackup)",
                Detail = sec.RetentionStopOnFull && !sec.AutoBackup ? "DANGER: /rt:true stops logging when full!" : sec.StatusNote,
                Reference = "CIS 18.9.27 / Event 4624-4688"
            });
        }

        // 5. Snapshots
        var snaps = _engine.ListSnapshots();

        var enabled = checks.Count(c => c.Status == "Enabled");
        var warn = checks.Count(c => c.Status == "Warning");
        var disabled = checks.Count(c => c.Status == "Disabled");
        var denied = checks.Count(c => c.Status == "AccessDenied");
        var na = checks.Count(c => c.Status == "NotAvailable");
        var denom = Math.Max(1, enabled + warn + disabled);
        var score = (int)Math.Round(((enabled + warn * 0.4) / denom) * 100);

        // Honest, deterministic auto-detection of whether Maximum Enterprise Logging is already enabled
        string[] coreIds = ["REG-CMDLINE", "REG-LEGACY", "REG-SBL", "REG-MOD", "REG-MODALL", "REG-TR", "SVC-EVTLOG"];
        int coreTotal = coreIds.Length;
        int coreOn = checks.Count(c => coreIds.Contains(c.Id) && c.Status == "Enabled");
        var secCheck = checks.FirstOrDefault(c => c.Id == "CH-SEC");
        bool secOk = secCheck is null || secCheck.Status is "Enabled" or "AccessDenied"; // Don't falsely disable when unprivileged

        var enterpriseOn = (coreOn == coreTotal) && secOk;
        _state.EnterpriseLoggingActive = enterpriseOn;
        _state.EnterpriseStatusLabel = enterpriseOn
            ? $"ACTIVE ({coreOn}/{coreTotal})"
            : (coreOn >= 2 ? $"PARTIAL ({coreOn}/{coreTotal})" : "DISABLED");

        return new PostureSnapshot
        {
            IsAdmin = _state.IsAdmin,
            ComplianceScore = Math.Clamp(score, 0, 100),
            EnabledCount = enabled,
            WarningCount = warn,
            DisabledCount = disabled,
            AccessDeniedCount = denied,
            NotAvailableCount = na,
            EnterpriseEngineActive = enterpriseOn,
            LatestSnapshotFile = snaps.FirstOrDefault(),
            AvailableSnapshots = snaps,
            Checks = checks
        };
    }

    public async Task<(bool Success, List<object> Events, string RawSummary)> RunEngineAsync(EnterpriseApplyRequest req, CancellationToken ct)
    {
        lock (_runLock)
        {
            if (_isRunning)
                return (false, [new { section = "Engine", item = "Concurrency", status = "FAILED", detail = "Enterprise Telemetry Engine is already running." }], "Already running");
            _isRunning = true;
        }

        var events = new List<object>();
        var mode = req.DryRun ? "DryRun" : (req.Enable ? "Apply" : "Rollback");

        _state.AuditTrail.Record(
            req.DryRun ? "ENTERPRISE_DRYRUN" : (req.Enable ? "ENTERPRISE_ENABLE" : "ENTERPRISE_ROLLBACK"),
            "Native In-Process Engine v5.0",
            "Started",
            $"Mode={mode}, Retention={req.RetentionMode ?? "Circular"}, ASR={req.AsrAction ?? "AuditMode"}");

        try
        {
        var (ok, summary, applied, alreadyOk, skipped, notAvail, failed) = await _engine.ExecuteAsync(req, step =>
            {
                events.Add(step);
                _state.Broadcast("enterprise_log", step);
            }, ct);

            // Always re-verify real OS state after Apply/Rollback so toggle & label match ground truth!
            if (!req.DryRun)
            {
                try
                {
                    var postVerify = CollectPosture();
                    summary = $"{summary} | Verified OS State: {_state.EnterpriseStatusLabel} (Score {postVerify.ComplianceScore}%)";
                }
                catch { }
            }

            var sumObj = new EnterpriseTelemetryEngine.StepEvent(
                DateTimeOffset.UtcNow.ToString("o"), mode, "Summary",
                $"{mode} Finished", ok ? "OK" : "WARNING", summary);
            events.Add(sumObj);
            _state.Broadcast("enterprise_log", sumObj);
            _state.Broadcast("enterprise_complete", new { mode, success = ok });
            _state.AuditTrail.Record(
                req.DryRun ? "ENTERPRISE_DRYRUN" : (req.Enable ? "ENTERPRISE_ENABLE" : "ENTERPRISE_ROLLBACK"),
                "Native In-Process Engine v5.0",
                ok ? "Success" : "Failed",
                summary);

            return (ok, events, summary);
        }
        catch (Exception ex)
        {
            _state.AuditTrail.Record("ENTERPRISE_ENGINE", mode, "Failed", ex.Message);
            return (false, [new { section = "Engine", item = "Exception", status = "FAILED", detail = ex.Message }], ex.Message);
        }
        finally
        {
            lock (_runLock) _isRunning = false;
        }
    }

    private static object? ReadRegValue(string subKey, string valueName)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(subKey, writable: false);
            return key?.GetValue(valueName);
        }
        catch { return null; }
    }

    private static PostureCheck CheckRegDword(string id, string section, string name, string subKey, string valueName, int expected, string sev, string refText)
    {
        var raw = ReadRegValue(subKey, valueName);
        if (raw is null)
        {
            return new PostureCheck
            {
                Id = id, Section = section, Name = name, Status = "Disabled", Severity = sev,
                CurrentValue = "Not set", RecommendedValue = expected.ToString(),
                Detail = $"HKLM\\{subKey}\\{valueName} is absent.", Reference = refText
            };
        }
        var ok = Convert.ToInt32(raw) == expected;
        return new PostureCheck
        {
            Id = id, Section = section, Name = name, Status = ok ? "Enabled" : "Warning", Severity = sev,
            CurrentValue = raw.ToString() ?? "", RecommendedValue = expected.ToString(),
            Detail = ok ? "Compliant with hardened baseline." : $"Expected {expected}, found {raw}.", Reference = refText
        };
    }

    private static PostureCheck CheckRegString(string id, string section, string name, string subKey, string valueName, string expected, string sev, string refText)
    {
        var raw = ReadRegValue(subKey, valueName)?.ToString();
        var ok = string.Equals(raw, expected, StringComparison.OrdinalIgnoreCase);
        return new PostureCheck
        {
            Id = id, Section = section, Name = name, Status = ok ? "Enabled" : (raw is null ? "Disabled" : "Warning"), Severity = sev,
            CurrentValue = raw ?? "Not set", RecommendedValue = expected,
            Detail = ok ? "Configured correctly." : "Missing wildcard '*' — Module Logging logs nothing without it!", Reference = refText
        };
    }

    private static PostureCheck CheckService(string id, string section, string name, string svcName, string sev, bool optionalIfAbsent = false)
    {
        var (found, running, stateText, startType) = QueryWindowsService(svcName);
        if (!found)
        {
            return new PostureCheck
            {
                Id = id, Section = section, Name = name,
                Status = optionalIfAbsent ? "NotAvailable" : "Warning", Severity = sev,
                CurrentValue = "Not installed / inaccessible", RecommendedValue = optionalIfAbsent ? "Optional" : "Running",
                Detail = $"Service '{svcName}' not found or access restricted.", Reference = svcName
            };
        }
        return new PostureCheck
        {
            Id = id, Section = section, Name = name,
            Status = running ? "Enabled" : "Warning", Severity = sev,
            CurrentValue = $"{stateText} ({startType})", RecommendedValue = "Running (Automatic)",
            Detail = running ? "Service active." : $"Service '{svcName}' is currently {stateText}.", Reference = svcName
        };
    }

    private static PostureCheck CheckServiceAny(string id, string section, string name, string[] svcNames, string sev, bool optionalIfAbsent)
    {
        foreach (var n in svcNames)
        {
            var (found, running, stateText, _) = QueryWindowsService(n);
            if (found)
            {
                return new PostureCheck
                {
                    Id = id, Section = section, Name = name,
                    Status = running ? "Enabled" : "Warning", Severity = sev,
                    CurrentValue = $"{n}: {stateText}", RecommendedValue = "Running",
                    Detail = running ? $"Detected running {n} service." : $"{n} exists but is {stateText}.", Reference = "Sysmon"
                };
            }
        }
        return new PostureCheck
        {
            Id = id, Section = section, Name = name,
            Status = optionalIfAbsent ? "NotAvailable" : "Disabled", Severity = sev,
            CurrentValue = "Not installed", RecommendedValue = "Installed & Running (Recommended)",
            Detail = "Install via Enterprise Logging opt-in verified Sysmon option or supply local signed binary.", Reference = "Sysinternals Sysmon"
        };
    }

    private static (bool Found, bool Running, string StateText, string StartType) QueryWindowsService(string svcName)
    {
        string startType = "Unknown";
        bool regFound = false;
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{svcName}", writable: false);
            if (key is not null)
            {
                regFound = true;
                var startVal = key.GetValue("Start");
                startType = startVal is int i ? i switch
                {
                    0 => "Boot",
                    1 => "System",
                    2 => "Automatic",
                    3 => "Manual",
                    4 => "Disabled",
                    _ => i.ToString()
                } : "Unknown";
            }
        }
        catch { }

        try
        {
            var psi = new ProcessStartInfo("sc.exe")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("query");
            psi.ArgumentList.Add(svcName);
            using var proc = Process.Start(psi);
            if (proc is not null)
            {
                var stdoutTask = proc.StandardOutput.ReadToEndAsync();
                var stderrTask = proc.StandardError.ReadToEndAsync();
                using var timeoutCts = new CancellationTokenSource(5000);
                try { proc.WaitForExitAsync(timeoutCts.Token).GetAwaiter().GetResult(); }
                catch (OperationCanceledException)
                {
                    try { proc.Kill(entireProcessTree: true); } catch { }
                    return regFound ? (true, false, "Timed Out", startType) : (false, false, "Timed Out", startType);
                }
                try { Task.WaitAll([stdoutTask, stderrTask], 1000); } catch { }
                var stdout = stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result : "";
                if (proc.ExitCode == 0)
                {
                    var isRunning = stdout.Contains("RUNNING", StringComparison.OrdinalIgnoreCase);
                    var stateText = isRunning ? "Running"
                        : stdout.Contains("STOPPED", StringComparison.OrdinalIgnoreCase) ? "Stopped"
                        : stdout.Contains("PAUSED", StringComparison.OrdinalIgnoreCase) ? "Paused"
                        : "Unknown";
                    return (true, isRunning, stateText, startType);
                }
            }
        }
        catch { }

        return regFound ? (true, false, "Access Restricted", startType) : (false, false, "Not Installed", startType);
    }
}
