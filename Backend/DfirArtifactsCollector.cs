using System.Diagnostics;
using System.IO;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

namespace Wlm.Backend;

public sealed record PersistenceEntry
{
    public required string Category { get; init; } // "Run Key" | "Winlogon" | "IFEO" | "Service" | "Startup Folder" | "AppInit"
    public required string Name { get; init; }
    public required string Location { get; init; }
    public required string Command { get; init; }
    public required string Risk { get; init; } // "High" | "Medium" | "Info"
    public required string Finding { get; init; }
}

public sealed record ForensicArtifactItem
{
    public required string ArtifactType { get; init; } // "Prefetch" | "Amcache" | "SRUM" | "CrashDump" | "Transcript" | "RecycleBin"
    public required string Name { get; init; }
    public required string Path { get; init; }
    public long SizeBytes { get; init; }
    public DateTimeOffset? LastModifiedUtc { get; init; }
    public required string Status { get; init; } // "Suspicious" | "Present" | "AccessDenied" | "Missing"
    public required string Note { get; init; }
}

public sealed record ProcessRiskItem
{
    public int Pid { get; init; }
    public required string Name { get; init; }
    public required string Path { get; init; }
    public double MemoryMb { get; init; }
    public int Threads { get; init; }
    public required string Risk { get; init; }
    public required string Finding { get; init; }
}

public sealed record NetworkEndpointItem
{
    public required string Protocol { get; init; } // "TCP" | "UDP"
    public required string State { get; init; }
    public required string LocalEndpoint { get; init; }
    public required string RemoteEndpoint { get; init; }
    public int Pid { get; init; }
    public required string ProcessName { get; init; }
    public required string Risk { get; init; }
}

public sealed record FimBaselineEntry
{
    public required string Path { get; init; }
    public required string Sha256 { get; init; }
    public long SizeBytes { get; init; }
    public DateTimeOffset RecordedUtc { get; init; }
}

public sealed record FimDriftItem
{
    public required string Status { get; init; } // "MODIFIED" | "DELETED" | "CREATED" | "OK" | "ACCESS_DENIED"
    public required string Path { get; init; }
    public required string ExpectedSha256 { get; init; }
    public required string CurrentSha256 { get; init; }
    public required DateTimeOffset CheckedUtc { get; init; }
}

/// <summary>
/// On-demand Velociraptor-style native Windows DFIR forensic artifact collector.
/// Runs zero continuous background loops so monitoring stays lightweight and lag-free.
/// </summary>
public static class DfirArtifactsCollector
{
    private static readonly string[] SuspiciousTokens =
    [
        "\\temp\\", "\\appdata\\local\\temp\\", "\\users\\public\\", "\\downloads\\",
        "\\$recycle.bin\\", "\\programdata\\", "powershell", "cmd.exe", "mshta",
        "rundll32", "regsvr32", "certutil", "wscript", "cscript", "bitsadmin",
        "-enc", "-encodedcommand", "downloadstring", "frombase64"
    ];

    public static List<PersistenceEntry> CollectPersistenceEntries()
    {
        var results = new List<PersistenceEntry>();

        void ReadRunKey(RegistryHive hive, RegistryView view, string subKey, string category, string rootLabel)
        {
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                using var key = baseKey.OpenSubKey(subKey, writable: false);
                if (key is null) return;
                foreach (var valName in key.GetValueNames())
                {
                    var cmd = key.GetValue(valName)?.ToString() ?? "";
                    if (string.IsNullOrWhiteSpace(cmd)) continue;
                    var (risk, finding) = ScoreCommand(cmd);
                    results.Add(new PersistenceEntry
                    {
                        Category = category,
                        Name = valName,
                        Location = $"{rootLabel}\\{subKey}",
                        Command = cmd,
                        Risk = risk,
                        Finding = finding
                    });
                }
            }
            catch { }
        }

        string[] runKeys =
        [
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"
        ];
        foreach (var rk in runKeys)
        {
            ReadRunKey(RegistryHive.LocalMachine, RegistryView.Registry64, rk, "Run Key", "HKLM64");
            ReadRunKey(RegistryHive.LocalMachine, RegistryView.Registry32, rk, "Run Key", "HKLM32");
            ReadRunKey(RegistryHive.CurrentUser, RegistryView.Default, rk, "Run Key", "HKCU");
        }

        // Winlogon Shell / Userinit hijack inspection
        try
        {
            using var wl = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon");
            if (wl is not null)
            {
                var shell = wl.GetValue("Shell")?.ToString() ?? "";
                var ui = wl.GetValue("Userinit")?.ToString() ?? "";
                results.Add(new PersistenceEntry
                {
                    Category = "Winlogon", Name = "Shell", Location = @"HKLM\...\Winlogon",
                    Command = shell,
                    Risk = shell.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase) ? "Info" : "High",
                    Finding = shell.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase) ? "Baseline explorer.exe" : "Non-default Winlogon Shell (potential hijack!)"
                });
                var uiOk = ui.TrimEnd(',').EndsWith(@"system32\userinit.exe", StringComparison.OrdinalIgnoreCase) && !ui.TrimEnd(',').Contains(',');
                results.Add(new PersistenceEntry
                {
                    Category = "Winlogon", Name = "Userinit", Location = @"HKLM\...\Winlogon",
                    Command = ui,
                    Risk = uiOk ? "Info" : "High",
                    Finding = uiOk ? "Baseline userinit.exe" : "Modified Userinit chain (potential persistence!)"
                });
            }
        }
        catch { }

        // AppInit_DLLs
        try
        {
            using var ai = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows");
            var dlls = ai?.GetValue("AppInit_DLLs")?.ToString()?.Trim() ?? "";
            if (!string.IsNullOrEmpty(dlls))
            {
                results.Add(new PersistenceEntry
                {
                    Category = "AppInit", Name = "AppInit_DLLs", Location = @"HKLM\...\Windows",
                    Command = dlls, Risk = "High", Finding = "Injected DLL loaded into GUI processes (T1546.010)."
                });
            }
        }
        catch { }

        // Image File Execution Options (IFEO) Debugger hijacks
        try
        {
            using var ifeo = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options");
            if (ifeo is not null)
            {
                foreach (var name in ifeo.GetSubKeyNames())
                {
                    try
                    {
                        using var sub = ifeo.OpenSubKey(name);
                        var dbg = sub?.GetValue("Debugger")?.ToString();
                        if (!string.IsNullOrWhiteSpace(dbg))
                        {
                            results.Add(new PersistenceEntry
                            {
                                Category = "IFEO", Name = name, Location = @"HKLM\...\IFEO\" + name,
                                Command = dbg, Risk = "High", Finding = "IFEO Debugger hijack registered (T1546.012)."
                            });
                        }
                    }
                    catch { }
                }
            }
        }
        catch { }

        // Startup folders (All Users + Current User)
        foreach (var (folder, label) in new[]
        {
            (Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "Common Startup"),
            (Environment.GetFolderPath(Environment.SpecialFolder.Startup), "User Startup")
        })
        {
            try
            {
                if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder)) continue;
                foreach (var f in Directory.EnumerateFiles(folder))
                {
                    var name = Path.GetFileName(f);
                    if (name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                    var (risk, finding) = ScoreCommand(f);
                    results.Add(new PersistenceEntry
                    {
                        Category = "Startup Folder", Name = name, Location = label,
                        Command = f, Risk = risk == "Info" ? "Medium" : risk,
                        Finding = finding == "Standard path" ? "Auto-start item in Startup folder" : finding
                    });
                }
            }
            catch { }
        }

        // Auto-start services pointing outside System32 / Program Files
        try
        {
            using var svcs = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (svcs is not null)
            {
                foreach (var svcName in svcs.GetSubKeyNames())
                {
                    try
                    {
                        using var sk = svcs.OpenSubKey(svcName);
                        if (sk is null) continue;
                        var start = sk.GetValue("Start") is int st ? st : -1;
                        if (start != 2) continue; // Automatic start only
                        var img = sk.GetValue("ImagePath")?.ToString() ?? "";
                        if (string.IsNullOrWhiteSpace(img)) continue;
                        var lower = img.ToLowerInvariant();
                        bool isSystem = lower.Contains("\\system32\\") || lower.Contains("\\syswow64\\") ||
                                        lower.Contains("program files") || lower.Contains("\\windows\\");
                        if (!isSystem || lower.Contains("\\temp\\") || lower.Contains("\\users\\public\\") || lower.Contains("\\appdata\\"))
                        {
                            var (risk, finding) = ScoreCommand(img);
                            results.Add(new PersistenceEntry
                            {
                                Category = "Service", Name = svcName, Location = @"HKLM\SYSTEM\...\Services\" + svcName,
                                Command = img, Risk = risk == "Info" ? "Medium" : risk,
                                Finding = finding == "Standard path" ? "Auto-start service outside standard OS directories" : finding
                            });
                        }
                    }
                    catch { }
                }
            }
        }
        catch { }

        return results.OrderByDescending(r => r.Risk == "High").ThenByDescending(r => r.Risk == "Medium").ThenBy(r => r.Category).ToList();
    }

    public static List<ForensicArtifactItem> CollectOsForensicArtifacts(string transcriptDir)
    {
        var items = new List<ForensicArtifactItem>();
        var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

        void ProbeSingleFile(string type, string path, string note)
        {
            try
            {
                if (!File.Exists(path))
                {
                    items.Add(new ForensicArtifactItem { ArtifactType = type, Name = Path.GetFileName(path), Path = path, Status = "Missing", Note = note });
                    return;
                }
                var fi = new FileInfo(path);
                items.Add(new ForensicArtifactItem
                {
                    ArtifactType = type, Name = fi.Name, Path = fi.FullName,
                    SizeBytes = fi.Length, LastModifiedUtc = new DateTimeOffset(fi.LastWriteTimeUtc, TimeSpan.Zero),
                    Status = "Present", Note = note
                });
            }
            catch (UnauthorizedAccessException)
            {
                items.Add(new ForensicArtifactItem { ArtifactType = type, Name = Path.GetFileName(path), Path = path, Status = "AccessDenied", Note = "Run WLMM as Administrator to inspect." });
            }
            catch (Exception ex)
            {
                items.Add(new ForensicArtifactItem { ArtifactType = type, Name = Path.GetFileName(path), Path = path, Status = "AccessDenied", Note = ex.Message });
            }
        }

        // Essential DFIR artifacts beyond Event Logs
        ProbeSingleFile("Amcache", Path.Combine(winDir, "AppCompat", "Programs", "Amcache.hve"), "Stores executed binary SHA-1 hashes, paths & product metadata (AmcacheParser-ready).");
        ProbeSingleFile("SRUM", Path.Combine(winDir, "System32", "sru", "SRUDB.dat"), "30-60 day historical per-app network bytes, CPU & energy usage ESE database.");
        ProbeSingleFile("CrashDump", Path.Combine(winDir, "MEMORY.DMP"), "Kernel full/active crash memory dump.");
        ProbeSingleFile("Hosts", Path.Combine(winDir, "System32", "drivers", "etc", "hosts"), "Local DNS override file (check for hijack/blocking entries).");

        // Prefetch (.pf) inventory
        var pfDir = Path.Combine(winDir, "Prefetch");
        try
        {
            if (Directory.Exists(pfDir))
            {
                foreach (var pf in Directory.EnumerateFiles(pfDir, "*.pf")
                             .Select(p => new FileInfo(p))
                             .OrderByDescending(f => f.LastWriteTimeUtc)
                             .Take(250))
                {
                    var n = pf.Name.ToLowerInvariant();
                    bool susp = n.StartsWith("powershell") || n.StartsWith("certutil") || n.StartsWith("mshta") ||
                                n.StartsWith("rundll32") || n.StartsWith("regsvr32") || n.StartsWith("vssadmin") ||
                                n.StartsWith("wmic") || n.StartsWith("bitsadmin") || n.StartsWith("procdump") ||
                                n.StartsWith("psexec") || n.StartsWith("mimikatz");
                    items.Add(new ForensicArtifactItem
                    {
                        ArtifactType = "Prefetch", Name = pf.Name, Path = pf.FullName,
                        SizeBytes = pf.Length, LastModifiedUtc = new DateTimeOffset(pf.LastWriteTimeUtc, TimeSpan.Zero),
                        Status = susp ? "Suspicious" : "Present",
                        Note = susp ? "LOLBin / high-value DFIR execution artifact (check last-run timestamp)." : "Program execution trace (.pf)"
                    });
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
            items.Add(new ForensicArtifactItem { ArtifactType = "Prefetch", Name = "Prefetch Directory", Path = pfDir, Status = "AccessDenied", Note = "Run WLMM as Administrator to read C:\\Windows\\Prefetch." });
        }
        catch { }

        // Minidumps
        var mdDir = Path.Combine(winDir, "Minidump");
        try
        {
            if (Directory.Exists(mdDir))
            {
                foreach (var f in Directory.EnumerateFiles(mdDir, "*.dmp").Select(p => new FileInfo(p)).OrderByDescending(f => f.LastWriteTimeUtc).Take(30))
                {
                    items.Add(new ForensicArtifactItem
                    {
                        ArtifactType = "CrashDump", Name = f.Name, Path = f.FullName,
                        SizeBytes = f.Length, LastModifiedUtc = new DateTimeOffset(f.LastWriteTimeUtc, TimeSpan.Zero),
                        Status = "Present", Note = "Kernel BSOD minidump."
                    });
                }
            }
        }
        catch { }

        // PowerShell Transcripts
        if (!string.IsNullOrWhiteSpace(transcriptDir))
        {
            try
            {
                if (Directory.Exists(transcriptDir))
                {
                    foreach (var f in Directory.EnumerateFiles(transcriptDir, "*.txt", SearchOption.AllDirectories)
                                 .Select(p => new FileInfo(p)).OrderByDescending(f => f.LastWriteTimeUtc).Take(60))
                    {
                        items.Add(new ForensicArtifactItem
                        {
                            ArtifactType = "Transcript", Name = f.Name, Path = f.FullName,
                            SizeBytes = f.Length, LastModifiedUtc = new DateTimeOffset(f.LastWriteTimeUtc, TimeSpan.Zero),
                            Status = "Present", Note = "ACL-hardened PowerShell forensic transcript."
                        });
                    }
                }
            }
            catch { }
        }

        return items;
    }

    public static List<ProcessRiskItem> CollectRunningProcesses()
    {
        var list = new List<ProcessRiskItem>();
        foreach (var proc in Process.GetProcesses())
        {
            using (proc)
            {
                string path = "";
                double memMb = 0;
                int threads = 0;
                try { memMb = Math.Round(proc.WorkingSet64 / (1024.0 * 1024.0), 1); } catch { }
                try { threads = proc.Threads.Count; } catch { }
                try { path = proc.MainModule?.FileName ?? ""; } catch { path = "(Protected / Access Denied)"; }

                var (risk, finding) = string.IsNullOrEmpty(path) || path.StartsWith('(')
                    ? ("Info", "System or protected process")
                    : ScoreCommand(path);

                list.Add(new ProcessRiskItem
                {
                    Pid = proc.Id,
                    Name = proc.ProcessName,
                    Path = path,
                    MemoryMb = memMb,
                    Threads = threads,
                    Risk = risk,
                    Finding = finding
                });
            }
        }
        return list.OrderByDescending(p => p.Risk == "High").ThenByDescending(p => p.Risk == "Medium").ThenByDescending(p => p.MemoryMb).ToList();
    }

    public static List<NetworkEndpointItem> CollectNetworkEndpoints()
    {
        var list = new List<NetworkEndpointItem>();
        var pidMap = new Dictionary<int, string>();
        foreach (var p in Process.GetProcesses())
        {
            using (p) { pidMap[p.Id] = p.ProcessName; }
        }

        // Parse read-only `netstat -ano` (exact PID mapping with zero P/Invoke complexity or elevated-only crashes)
        try
        {
            var psi = new ProcessStartInfo("netstat.exe")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("-ano");
            using var proc = Process.Start(psi);
            if (proc is not null)
            {
                var stdoutTask = proc.StandardOutput.ReadToEndAsync();
                var stderrTask = proc.StandardError.ReadToEndAsync();
                using var timeoutCts = new CancellationTokenSource(8000);
                try { proc.WaitForExitAsync(timeoutCts.Token).GetAwaiter().GetResult(); }
                catch (OperationCanceledException)
                {
                    try { proc.Kill(entireProcessTree: true); } catch { }
                    return list;
                }
                try { Task.WaitAll([stdoutTask, stderrTask], 1500); } catch { }
                var outText = stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result : "";
                foreach (var raw in outText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
                {
                    var parts = raw.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length < 4) continue;
                    var proto = parts[0].ToUpperInvariant();
                    if (proto is not ("TCP" or "UDP")) continue;

                    string local = parts[1];
                    string remote = parts[2];
                    string state = proto == "TCP" && parts.Length >= 5 ? parts[3] : "LISTENING";
                    string pidStr = proto == "TCP" && parts.Length >= 5 ? parts[4] : parts[3];
                    int.TryParse(pidStr, out var pid);
                    var pname = pidMap.GetValueOrDefault(pid, pid == 0 ? "Idle" : $"PID {pid}");

                    bool external = !remote.StartsWith("127.") && !remote.StartsWith("0.0.0.0") &&
                                    !remote.StartsWith("[::") && !remote.StartsWith("*:*") &&
                                    !remote.StartsWith("192.168.") && !remote.StartsWith("10.");
                    bool oddProc = pname.Equals("powershell", StringComparison.OrdinalIgnoreCase) ||
                                   pname.Equals("cmd", StringComparison.OrdinalIgnoreCase) ||
                                   pname.Equals("mshta", StringComparison.OrdinalIgnoreCase) ||
                                   pname.Equals("rundll32", StringComparison.OrdinalIgnoreCase) ||
                                   pname.Equals("certutil", StringComparison.OrdinalIgnoreCase);

                    var risk = (external && oddProc) ? "High" : (external && state == "ESTABLISHED" ? "Info" : "Info");
                    list.Add(new NetworkEndpointItem
                    {
                        Protocol = proto,
                        State = state,
                        LocalEndpoint = local,
                        RemoteEndpoint = remote,
                        Pid = pid,
                        ProcessName = pname,
                        Risk = risk
                    });
                }
            }
        }
        catch
        {
            // Graceful fallback via IPGlobalProperties
            var ipg = IPGlobalProperties.GetIPGlobalProperties();
            foreach (var c in ipg.GetActiveTcpConnections())
                list.Add(new NetworkEndpointItem { Protocol = "TCP", State = c.State.ToString(), LocalEndpoint = c.LocalEndPoint.ToString(), RemoteEndpoint = c.RemoteEndPoint.ToString(), Pid = 0, ProcessName = "—", Risk = "Info" });
        }

        return list.OrderByDescending(e => e.Risk == "High").ThenBy(e => e.Protocol).ThenBy(e => e.State).ToList();
    }

    public static (string Sha256, string Sha1, long SizeBytes) HashFile(string path)
    {
        var fi = new FileInfo(path);
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var sha256 = Convert.ToHexStringLower(SHA256.HashData(fs));
        fs.Position = 0;
        var sha1 = Convert.ToHexStringLower(SHA1.HashData(fs));
        return (sha256, sha1, fi.Length);
    }

    public static List<FimBaselineEntry> CaptureFimBaseline(IEnumerable<string> paths)
    {
        var list = new List<FimBaselineEntry>();
        foreach (var p in paths.Where(x => !string.IsNullOrWhiteSpace(x)).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                if (File.Exists(p))
                {
                    var (sha256, _, size) = HashFile(p);
                    list.Add(new FimBaselineEntry { Path = p, Sha256 = sha256, SizeBytes = size, RecordedUtc = DateTimeOffset.UtcNow });
                }
            }
            catch { }
        }
        return list;
    }

    public static List<FimDriftItem> CheckFimDrift(IEnumerable<FimBaselineEntry> baseline)
    {
        var results = new List<FimDriftItem>();
        foreach (var b in baseline)
        {
            try
            {
                if (!File.Exists(b.Path))
                {
                    results.Add(new FimDriftItem { Status = "DELETED", Path = b.Path, ExpectedSha256 = b.Sha256, CurrentSha256 = "(missing)", CheckedUtc = DateTimeOffset.UtcNow });
                    continue;
                }
                var (cur, _, _) = HashFile(b.Path);
                results.Add(new FimDriftItem
                {
                    Status = cur.Equals(b.Sha256, StringComparison.OrdinalIgnoreCase) ? "OK" : "MODIFIED",
                    Path = b.Path, ExpectedSha256 = b.Sha256, CurrentSha256 = cur, CheckedUtc = DateTimeOffset.UtcNow
                });
            }
            catch (UnauthorizedAccessException)
            {
                results.Add(new FimDriftItem { Status = "ACCESS_DENIED", Path = b.Path, ExpectedSha256 = b.Sha256, CurrentSha256 = "(denied)", CheckedUtc = DateTimeOffset.UtcNow });
            }
            catch
            {
                results.Add(new FimDriftItem { Status = "ACCESS_DENIED", Path = b.Path, ExpectedSha256 = b.Sha256, CurrentSha256 = "(error)", CheckedUtc = DateTimeOffset.UtcNow });
            }
        }
        return results.OrderByDescending(r => r.Status != "OK").ToList();
    }

    private static (string Risk, string Finding) ScoreCommand(string cmd)
    {
        var lower = cmd.ToLowerInvariant();
        if (lower.Contains("\\temp\\") || lower.Contains("\\users\\public\\") || lower.Contains("\\downloads\\") ||
            lower.Contains("-enc") || lower.Contains("downloadstring") || lower.Contains("frombase64") || lower.Contains("mshta"))
            return ("High", "Suspicious user-writable path or encoded/LOLBin command");
        foreach (var t in SuspiciousTokens)
        {
            if (lower.Contains(t, StringComparison.Ordinal))
                return ("Medium", $"Review token: {t.Trim('\\')}");
        }
        return ("Info", "Standard path");
    }
}
