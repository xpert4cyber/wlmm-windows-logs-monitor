using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.IO.Enumeration;
using System.Security.Cryptography;
using System.Text;

namespace Wlm.Backend;

public sealed class DriveDeepScanner
{
    private readonly WlmState _state;

    private static readonly HashSet<string> DirectLogExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".evtx", ".evt", ".etl", ".log", ".elg", ".blg", ".jsonl", ".ndjson",
        ".syslog", ".audit", ".err", ".trace", ".w3c", ".dmp"
    };

    private static readonly string[] LogDirKeywords =
    [
        "\\logs\\", "\\log\\", "\\logfiles\\", "\\transcripts\\", "\\ps_transcripts\\",
        "\\panther\\", "\\windows\\logs\\cbs\\", "\\windows\\logs\\dism\\", "\\windows\\debug\\",
        "\\eventlogs\\", "\\crashdumps\\", "\\wer\\", "\\w3svc", "\\logfiles\\firewall\\",
        "\\windowsdefender\\", "\\syslog\\", "\\etw\\", "\\evtx\\"
    ];

    private static readonly string[] LogTxtNameHints =
    [
        "log", "audit", "trace", "error", "debug", "transcript", "setupapi",
        "stderr", "stdout", "crash", "event", "security", "firewall", "syslog", "install"
    ];

    private static readonly string[] CriticalChannelNames =
    [
        "Security", "System", "Application", "Setup", "ForwardedEvents",
        "Windows PowerShell",
        "Microsoft-Windows-PowerShell/Operational",
        "Microsoft-Windows-PowerShell/Admin",
        "Microsoft-Windows-Sysmon/Operational",
        "Microsoft-Windows-Windows Defender/Operational",
        "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
        "Microsoft-Windows-WMI-Activity/Operational",
        "Microsoft-Windows-TaskScheduler/Operational",
        "Microsoft-Windows-SMBServer/Operational",
        "Microsoft-Windows-SMBServer/Audit",
        "Microsoft-Windows-SMBClient/Operational",
        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
        "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
        "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational",
        "Microsoft-Windows-DNS-Client/Operational",
        "Microsoft-Windows-AppLocker/EXE and DLL",
        "Microsoft-Windows-AppLocker/MSI and Script",
        "Microsoft-Antimalware-Scan-Interface/Operational",
        "Microsoft-Windows-CodeIntegrity/Operational",
        "Microsoft-Windows-Bits-Client/Operational",
        "Microsoft-Windows-WinRM/Operational",
        "Microsoft-Windows-LSA/Operational",
        "Microsoft-Windows-NTLM/Operational",
        "Microsoft-Windows-Kerberos/Operational",
        "Microsoft-Windows-PrintService/Operational",
        "Microsoft-Windows-PrintService/Admin",
        "Microsoft-Windows-Security-Mitigations/KernelMode",
        "Microsoft-Windows-Security-Mitigations/UserMode",
        "Microsoft-Windows-Shell-Core/Operational",
        "Microsoft-Windows-WER-SystemErrorReporting/Operational",
        "Directory Service",
        "DFS Replication",
        "Active Directory Web Services",
        "DNS Server",
        "Windows Server Update Services",
        "Microsoft-Windows-DHCP-Server/Operational",
        "DhcpAdminEvents",
        "Microsoft-Windows-CertificationAuthority/Operational",
        "Microsoft-Windows-Hyper-V-VMMS-Admin",
        "Microsoft-Windows-FailoverClustering/Operational",
        "Microsoft-Windows-IIS-Configuration/Operational",
        "Microsoft-Windows-IIS-Logging/Logs",
        "Microsoft-Windows-FileServer/Operational",
        "AD FS/Admin"
    ];

    private readonly record struct DirWork(string Path, string DriveName, int Depth, bool ForceIncludeAll);
    private readonly record struct EntryHit(string FullPath, bool IsDirectory, long Length, DateTimeOffset LastWriteUtc);

    public DriveDeepScanner(WlmState state)
    {
        _state = state;
    }

    public async Task<List<DiscoveredLogSource>> RunDeepScanAsync(CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var prog = _state.ScanProgress;
        prog.IsScanning = true;
        prog.Stage = "EventChannels";
        prog.StartedUtc = DateTimeOffset.UtcNow;
        prog.CompletedUtc = null;
        prog.ErrorMessage = null;
        prog.FoldersScanned = 0;
        prog.FilesInspected = 0;
        prog.AccessDeniedCount = 0;
        prog.ChannelsFound = 0;
        prog.ChannelsAccessible = 0;
        prog.FileArtifactsFound = 0;
        prog.HeadersInspected = 0;
        prog.HeadersTotal = 0;
        prog.PercentEstimate = 2;

        var sysRoot = GetWindowsSystemDriveRoot();
        var workers = Math.Clamp(Environment.ProcessorCount * 2, 8, 64);
        _state.AuditTrail.Record(
            "DEEP_SCAN",
            $"{sysRoot}+EventChannels",
            "Started",
            $"Turbo parallel Windows OS drive scan initiated on {sysRoot} ({Environment.ProcessorCount} logical cores, {workers} I/O workers, unlimited depth). Non-OS drives are skipped.");
        _state.Broadcast("scan_progress", prog);

        var discovered = new ConcurrentDictionary<string, DiscoveredLogSource>(Environment.ProcessorCount * 2, 4096, StringComparer.OrdinalIgnoreCase);

        try
        {
            // Phase 1: Parallel native enumeration of ALL Windows Event Log channels
            await Task.Run(() => EnumerateWindowsEventChannelsParallel(discovered, prog, sw, workers, ct), ct);
            prog.PercentEstimate = 18;
            _state.Broadcast("scan_progress", prog);

            // Phase 2: Auto-detected Windows OS drive ONLY + on-OS-drive custom paths crawled simultaneously via lock-free work-stealing
            var driveSummaries = GetEligibleDrives();
            _state.Drives = driveSummaries;
            prog.DrivesTotal = driveSummaries.Count;
            prog.DrivesCompleted = 0;
            prog.Stage = "Filesystem";
            _state.Broadcast("scan_progress", prog);

            var dataRootTrimmed = Path.GetFullPath(_state.DataRoot).TrimEnd('\\');
            var dataRootNorm = dataRootTrimmed + "\\";
            var excludedTokens = _state.Settings.ExcludedDirectories
                .Where(e => !string.IsNullOrWhiteSpace(e))
                .Select(e => e.Trim().ToLowerInvariant())
                .ToArray();

            var roots = new List<DirWork>(driveSummaries.Count + _state.Settings.CustomWatchPaths.Count);
            foreach (var drv in driveSummaries)
                roots.Add(new DirWork(drv.Name, drv.Name, 0, ForceIncludeAll: false));

            var textToInspect = new ConcurrentBag<DiscoveredLogSource>();

            foreach (var custom in _state.Settings.CustomWatchPaths)
            {
                if (string.IsNullOrWhiteSpace(custom)) continue;
                try
                {
                    if (!IsPathOnDrive(custom, sysRoot)) continue;
                    if (File.Exists(custom))
                    {
                        var fi = new FileInfo(custom);
                        var src = CreateFileArtifact(fi.FullName, fi.Length, new DateTimeOffset(fi.LastWriteTimeUtc, TimeSpan.Zero), sysRoot, forceInclude: true);
                        discovered[src.Id] = src;
                        if (NeedsHeaderPeek(src.Format, fi.Extension)) textToInspect.Add(src);
                    }
                    else if (Directory.Exists(custom))
                    {
                        roots.Add(new DirWork(custom, sysRoot, 0, ForceIncludeAll: true));
                    }
                }
                catch { }
            }

            long foldersScanned = 0;
            long filesInspected = 0;
            long accessDenied = prog.AccessDeniedCount;
            long fileArtifactsFound = textToInspect.Count;

            if (roots.Count > 0)
            {
                await Task.Run(() => ScanRootsWorkStealing(
                    roots,
                    discovered,
                    textToInspect,
                    prog,
                    dataRootTrimmed,
                    dataRootNorm,
                    excludedTokens,
                    workers,
                    sw,
                    ref foldersScanned,
                    ref filesInspected,
                    ref accessDenied,
                    ref fileArtifactsFound,
                    ct), ct);
            }

            prog.DrivesCompleted = driveSummaries.Count;
            prog.FoldersScanned = Volatile.Read(ref foldersScanned);
            prog.FilesInspected = Volatile.Read(ref filesInspected);
            prog.AccessDeniedCount = Volatile.Read(ref accessDenied);
            prog.FileArtifactsFound = (int)Volatile.Read(ref fileArtifactsFound);
            prog.PercentEstimate = 86;
            prog.Stage = "Inspecting";
            _state.Broadcast("scan_progress", prog);

            // Phase 2.5: Parallel zero-allocation header format inspection (SequentialScan + ArrayPool)
            var inspectList = textToInspect.ToArray();
            prog.HeadersInspected = 0;
            prog.HeadersTotal = inspectList.Length;
            if (inspectList.Length > 0)
            {
                _state.Broadcast("scan_progress", prog);
                await Task.Run(() => InspectTextHeadersParallel(inspectList, prog, workers, sw, ref accessDenied, ct), ct);
            }

            // Phase 3: Single-pass O(N) drive summary rollup & final indexing
            prog.Stage = "Classifying";
            prog.PercentEstimate = 97;
            _state.Broadcast("scan_progress", prog);

            var finalList = discovered.Values
                .OrderByDescending(s => s.IsCritical)
                .ThenBy(s => s.Kind)
                .ThenByDescending(s => s.LastModifiedUtc ?? DateTimeOffset.MinValue)
                .ToList();

            var driveTotals = new Dictionary<string, (int Count, long Bytes)>(StringComparer.OrdinalIgnoreCase);
            int fileCount = 0, chCount = 0, chOk = 0;
            foreach (var s in finalList)
            {
                if (s.Kind == LogSourceKind.WindowsEventChannel)
                {
                    chCount++;
                    if (s.Accessible) chOk++;
                }
                else
                {
                    fileCount++;
                }
                if (!string.IsNullOrEmpty(s.Drive))
                {
                    var cur = driveTotals.GetValueOrDefault(s.Drive);
                    driveTotals[s.Drive] = (cur.Count + 1, cur.Bytes + s.SizeBytes);
                }
            }
            foreach (var drv in driveSummaries)
            {
                if (driveTotals.TryGetValue(drv.Name, out var agg))
                {
                    drv.ArtifactsFound = agg.Count;
                    drv.ArtifactBytes = agg.Bytes;
                }
            }

            prog.FileArtifactsFound = fileCount;
            prog.ChannelsFound = chCount;
            prog.ChannelsAccessible = chOk;
            prog.HeadersInspected = prog.HeadersTotal;
            prog.AccessDeniedCount = Volatile.Read(ref accessDenied);
            prog.ElapsedSeconds = Math.Round(sw.Elapsed.TotalSeconds, 2);
            prog.PercentEstimate = 100;
            prog.Stage = "Complete";
            prog.IsScanning = false;
            prog.CompletedUtc = DateTimeOffset.UtcNow;

            _state.ReplaceSources(finalList);
            _state.Broadcast("scan_progress", prog);
            _state.AuditTrail.Record(
                "DEEP_SCAN",
                sysRoot,
                "Success",
                $"Turbo OS-drive scan on {sysRoot} ({workers} workers): {chCount} channel(s) ({chOk} ok) + {fileCount} artifact(s) across {prog.FoldersScanned:N0} folders / {prog.FilesInspected:N0} files in {prog.ElapsedSeconds}s. Burst scan resources released.");

            return finalList;
        }
        catch (OperationCanceledException)
        {
            prog.Stage = "Cancelled";
            prog.IsScanning = false;
            prog.ElapsedSeconds = Math.Round(sw.Elapsed.TotalSeconds, 2);
            prog.CompletedUtc = DateTimeOffset.UtcNow;
            _state.Broadcast("scan_progress", prog);
            _state.AuditTrail.Record("DEEP_SCAN", sysRoot, "Cancelled", "Scan cancelled by user.");
            throw;
        }
        catch (Exception ex)
        {
            prog.Stage = "Error";
            prog.ErrorMessage = ex.Message;
            prog.IsScanning = false;
            prog.ElapsedSeconds = Math.Round(sw.Elapsed.TotalSeconds, 2);
            prog.CompletedUtc = DateTimeOffset.UtcNow;
            _state.Broadcast("scan_progress", prog);
            _state.AuditTrail.Record("DEEP_SCAN", sysRoot, "Failed", ex.Message);
            throw;
        }
        finally
        {
            // Release temporary burst-scan allocations promptly so RAM/CPU return to calm normal baseline
            discovered.Clear();
            GC.Collect(2, GCCollectionMode.Optimized, blocking: false);
        }
    }

    private void EnumerateWindowsEventChannelsParallel(
        ConcurrentDictionary<string, DiscoveredLogSource> discovered,
        ScanProgress prog,
        Stopwatch totalSw,
        int workers,
        CancellationToken ct)
    {
        var criticalSet = new HashSet<string>(CriticalChannelNames, StringComparer.OrdinalIgnoreCase);
        List<string> names = [];
        bool nativeFailed = false;
        string nativeErr = "";

        try
        {
            // Never dispose EventLogSession.GlobalSession singleton!
            names = EventLogSession.GlobalSession.GetLogNames()
                .Where(n => !string.IsNullOrWhiteSpace(n))
                .ToList();
        }
        catch (Exception ex)
        {
            nativeFailed = true;
            nativeErr = ex.Message;
        }

        if (nativeFailed)
        {
            var fallbackNames = TryWevtutilListChannels(out var wevtErr);
            if (fallbackNames.Count > 0)
            {
                names = fallbackNames;
                nativeFailed = false;
            }
            else
            {
                var sysDrive = GetWindowsSystemDriveRoot();
                foreach (var ch in CriticalChannelNames)
                {
                    ct.ThrowIfCancellationRequested();
                    var id = MakeId("evt", ch);
                    discovered[id] = new DiscoveredLogSource
                    {
                        Id = id,
                        Name = ch,
                        PathOrChannel = ch,
                        Kind = LogSourceKind.WindowsEventChannel,
                        Category = ClassifyChannelCategory(ch),
                        Vendor = "Microsoft Windows",
                        Format = "EVTX",
                        Drive = sysDrive,
                        OsEnabled = false,
                        MonitorEnabled = false,
                        Accessible = false,
                        IsCritical = true,
                        StatusNote = $"Access Denied — Run as Administrator ({(string.IsNullOrWhiteSpace(wevtErr) ? nativeErr : wevtErr)})"
                    };
                }
                prog.ChannelsFound = CriticalChannelNames.Length;
                prog.ChannelsAccessible = 0;
                prog.AccessDeniedCount++;
                return;
            }
        }

        var sysRoot = GetWindowsSystemDriveRoot();
        var total = Math.Max(1, names.Count);
        int done = 0;
        int okCount = 0;
        int denied = 0;
        long lastEmitTicks = Stopwatch.GetTimestamp();
        var emitIntervalTicks = Stopwatch.Frequency / 8; // ~125ms

        Parallel.ForEach(
            names,
            new ParallelOptions { MaxDegreeOfParallelism = Math.Clamp(workers, 4, 32), CancellationToken = ct },
            ch =>
            {
                bool osEnabled = false;
                bool accessible = true;
                long maxSize = 0;
                long sizeBytes = 0;
                long records = 0;
                bool retention = false;
                bool autoBackup = false;
                string note = "Active";
                DateTimeOffset? lastMod = null;

                try
                {
                    using var cfg = new EventLogConfiguration(ch);
                    osEnabled = cfg.IsEnabled;
                    maxSize = cfg.MaximumSizeInBytes;
                    retention = cfg.LogMode == EventLogMode.Retain;
                    autoBackup = cfg.LogMode == EventLogMode.AutoBackup;
                }
                catch (UnauthorizedAccessException)
                {
                    accessible = false;
                    note = "Access Denied (Run as Admin)";
                    Interlocked.Increment(ref denied);
                }
                catch (Exception ex)
                {
                    accessible = false;
                    note = ex.Message;
                }

                if (accessible)
                {
                    try
                    {
                        var info = EventLogSession.GlobalSession.GetLogInformation(ch, PathType.LogName);
                        sizeBytes = info.FileSize ?? 0;
                        records = info.RecordCount ?? 0;
                        if (info.LastWriteTime.HasValue)
                            lastMod = new DateTimeOffset(info.LastWriteTime.Value.ToUniversalTime(), TimeSpan.Zero);
                    }
                    catch { }
                    Interlocked.Increment(ref okCount);
                    note = osEnabled ? "OS Enabled" : "OS Disabled";
                }

                var isCrit = criticalSet.Contains(ch);
                var id = MakeId("evt", ch);
                discovered[id] = new DiscoveredLogSource
                {
                    Id = id,
                    Name = ch,
                    PathOrChannel = ch,
                    Kind = LogSourceKind.WindowsEventChannel,
                    Category = ClassifyChannelCategory(ch),
                    Vendor = "Microsoft Windows",
                    Format = "EVTX",
                    Drive = sysRoot,
                    SizeBytes = sizeBytes,
                    MaxSizeBytes = maxSize,
                    RecordCount = records,
                    OsEnabled = osEnabled,
                    MonitorEnabled = accessible && osEnabled && (isCrit || records > 0 || ch is "System" or "Application" or "Security"),
                    Accessible = accessible,
                    IsCritical = isCrit,
                    RetentionStopOnFull = retention,
                    AutoBackup = autoBackup,
                    StatusNote = note,
                    LastModifiedUtc = lastMod
                };

                var d = Interlocked.Increment(ref done);
                var now = Stopwatch.GetTimestamp();
                var prev = Volatile.Read(ref lastEmitTicks);
                if (now - prev >= emitIntervalTicks && Interlocked.CompareExchange(ref lastEmitTicks, now, prev) == prev)
                {
                    prog.ChannelsFound = d;
                    prog.ChannelsAccessible = Volatile.Read(ref okCount);
                    prog.AccessDeniedCount = Volatile.Read(ref denied);
                    prog.ElapsedSeconds = Math.Round(totalSw.Elapsed.TotalSeconds, 1);
                    prog.PercentEstimate = 2 + (16.0 * d / total);
                    _state.Broadcast("scan_progress", prog);
                }
            });

        prog.ChannelsFound = Volatile.Read(ref done);
        prog.ChannelsAccessible = Volatile.Read(ref okCount);
        prog.AccessDeniedCount = Volatile.Read(ref denied);
    }

    private void ScanRootsWorkStealing(
        List<DirWork> roots,
        ConcurrentDictionary<string, DiscoveredLogSource> discovered,
        ConcurrentBag<DiscoveredLogSource> textToInspect,
        ScanProgress prog,
        string dataRootTrimmed,
        string dataRootNorm,
        string[] excludedTokens,
        int workers,
        Stopwatch totalSw,
        ref long foldersScanned,
        ref long filesInspected,
        ref long accessDenied,
        ref long fileArtifactsFound,
        CancellationToken ct)
    {
        var maxDepth = _state.Settings.MaxScanDepth <= 0 ? int.MaxValue : _state.Settings.MaxScanDepth;
        var queue = new ConcurrentQueue<DirWork>();
        long pending = 0;
        long topWorkTotal = 0;
        long topWorkDone = 0;
        using var workAvailable = new ManualResetEventSlim(false);

        foreach (var root in roots)
        {
            Interlocked.Increment(ref pending);
            Interlocked.Increment(ref topWorkTotal);
            queue.Enqueue(root);
        }
        workAvailable.Set();

        long lastEmitTicks = Stopwatch.GetTimestamp();
        var emitIntervalTicks = Stopwatch.Frequency / 8; // ~125ms
        string latestPath = roots[0].Path;
        string latestDrive = roots[0].DriveName;

        // Capture ref variables into local closures safely via boxless helper wrapper
        var counters = new ScanCounters
        {
            Folders = Volatile.Read(ref foldersScanned),
            Files = Volatile.Read(ref filesInspected),
            Denied = Volatile.Read(ref accessDenied),
            Artifacts = Volatile.Read(ref fileArtifactsFound)
        };

        var enumOpts = new EnumerationOptions
        {
            IgnoreInaccessible = true,
            RecurseSubdirectories = false,
            ReturnSpecialDirectories = false,
            AttributesToSkip = 0 // NEVER skip System/Hidden logs! ReparsePoint handled on directories only below.
        };

        var tasks = new Task[workers];
        for (int w = 0; w < workers; w++)
        {
            tasks[w] = Task.Run(() =>
            {
                while (!ct.IsCancellationRequested)
                {
                    if (queue.TryDequeue(out var work))
                    {
                        try
                        {
                            if (work.Depth > maxDepth) continue;

                            var dir = work.Path;
                            if (dir.Equals(dataRootTrimmed, StringComparison.OrdinalIgnoreCase) ||
                                dir.StartsWith(dataRootNorm, StringComparison.OrdinalIgnoreCase))
                                continue;

                            var dirLower = dir.ToLowerInvariant();
                            if (!work.ForceIncludeAll && ShouldSkipDirectory(dirLower, excludedTokens))
                                continue;

                            bool dirInLogFolder = HasLogDirKeyword(dirLower);
                            long localFiles = 0;
                            long localArtifacts = 0;
                            int nextDepth = work.Depth + 1;
                            bool canRecurse = nextDepth <= maxDepth;

                            try
                            {
                                var enumerable = new FileSystemEnumerable<EntryHit>(
                                    dir,
                                    (ref FileSystemEntry entry) => new EntryHit(
                                        entry.ToFullPath(),
                                        entry.IsDirectory,
                                        entry.IsDirectory ? 0 : entry.Length,
                                        entry.IsDirectory ? default : entry.LastWriteTimeUtc),
                                    enumOpts)
                                {
                                    ShouldIncludePredicate = (ref FileSystemEntry entry) =>
                                    {
                                        if (entry.IsDirectory)
                                        {
                                            // Skip symlink/junction directories to prevent infinite loops
                                            return canRecurse && (entry.Attributes & FileAttributes.ReparsePoint) == 0;
                                        }
                                        localFiles++;
                                        return work.ForceIncludeAll || LooksLikeLogArtifactSpan(entry.FileName, dirInLogFolder);
                                    }
                                };

                                bool pushedAny = false;
                                foreach (var hit in enumerable)
                                {
                                    if (hit.IsDirectory)
                                    {
                                        var subLower = hit.FullPath.ToLowerInvariant();
                                        if (!work.ForceIncludeAll && ShouldSkipDirectory(subLower, excludedTokens))
                                            continue;

                                        Interlocked.Increment(ref pending);
                                        if (nextDepth == 1) Interlocked.Increment(ref topWorkTotal);
                                        queue.Enqueue(new DirWork(hit.FullPath, work.DriveName, nextDepth, work.ForceIncludeAll));
                                        pushedAny = true;
                                    }
                                    else
                                    {
                                        var src = CreateFileArtifact(hit.FullPath, hit.Length, hit.LastWriteUtc, work.DriveName, work.ForceIncludeAll);
                                        if (discovered.TryAdd(src.Id, src))
                                        {
                                            localArtifacts++;
                                            if (NeedsHeaderPeek(src.Format, Path.GetExtension(hit.FullPath)))
                                                textToInspect.Add(src);
                                        }
                                    }
                                }

                                if (pushedAny) workAvailable.Set();
                            }
                            catch (UnauthorizedAccessException)
                            {
                                Interlocked.Increment(ref counters.Denied);
                            }
                            catch (OperationCanceledException) { throw; }
                            catch { }

                            var fTotal = Interlocked.Increment(ref counters.Folders);
                            if (localFiles > 0) Interlocked.Add(ref counters.Files, localFiles);
                            if (localArtifacts > 0) Interlocked.Add(ref counters.Artifacts, localArtifacts);

                            Volatile.Write(ref latestPath, dir);
                            Volatile.Write(ref latestDrive, work.DriveName);

                            var now = Stopwatch.GetTimestamp();
                            var prev = Volatile.Read(ref lastEmitTicks);
                            if (now - prev >= emitIntervalTicks && Interlocked.CompareExchange(ref lastEmitTicks, now, prev) == prev)
                            {
                                var topDone = Volatile.Read(ref topWorkDone);
                                var topTot = Math.Max(1, Volatile.Read(ref topWorkTotal));
                                var branchRatio = Math.Clamp((double)topDone / topTot, 0.0, 1.0);
                                var volRatio = 1.0 - Math.Exp(-fTotal / 18000.0);
                                prog.CurrentDrive = Volatile.Read(ref latestDrive);
                                prog.CurrentPath = Volatile.Read(ref latestPath);
                                prog.FoldersScanned = fTotal;
                                prog.FilesInspected = Volatile.Read(ref counters.Files);
                                prog.AccessDeniedCount = Volatile.Read(ref counters.Denied);
                                prog.FileArtifactsFound = (int)Volatile.Read(ref counters.Artifacts);
                                prog.ElapsedSeconds = Math.Round(totalSw.Elapsed.TotalSeconds, 1);
                                prog.PercentEstimate = Math.Min(85.0, 18.0 + 67.0 * Math.Max(branchRatio * 0.85, volRatio));
                                _state.Broadcast("scan_progress", prog);
                            }
                        }
                        finally
                        {
                            if (work.Depth <= 1) Interlocked.Increment(ref topWorkDone);
                            if (Interlocked.Decrement(ref pending) == 0)
                                workAvailable.Set();
                        }
                    }
                    else
                    {
                        if (Volatile.Read(ref pending) == 0) break;
                        workAvailable.Reset();
                        if (Volatile.Read(ref pending) == 0 || !queue.IsEmpty)
                        {
                            workAvailable.Set();
                            continue;
                        }
                        workAvailable.Wait(25, ct);
                    }
                }
            }, ct);
        }

        Task.WaitAll(tasks);

        foldersScanned = Volatile.Read(ref counters.Folders);
        filesInspected = Volatile.Read(ref counters.Files);
        accessDenied = Volatile.Read(ref counters.Denied);
        fileArtifactsFound = Volatile.Read(ref counters.Artifacts);
    }

    private sealed class ScanCounters
    {
        public long Folders;
        public long Files;
        public long Denied;
        public long Artifacts;
    }

    private void InspectTextHeadersParallel(
        DiscoveredLogSource[] items,
        ScanProgress prog,
        int workers,
        Stopwatch totalSw,
        ref long accessDenied,
        CancellationToken ct)
    {
        int total = items.Length;
        int done = 0;
        long deniedBase = accessDenied;
        long deniedLocal = 0;
        long lastEmitTicks = Stopwatch.GetTimestamp();
        var emitIntervalTicks = Stopwatch.Frequency / 8;

        Parallel.ForEach(
            items,
            new ParallelOptions { MaxDegreeOfParallelism = Math.Clamp(workers, 8, 48), CancellationToken = ct },
            src =>
            {
                var path = src.PathOrChannel;
                string? firstLine = null;
                byte[] buf = ArrayPool<byte>.Shared.Rent(1024);
                try
                {
                    using var fs = new FileStream(
                        path,
                        FileMode.Open,
                        FileAccess.Read,
                        FileShare.ReadWrite | FileShare.Delete,
                        bufferSize: 1024,
                        FileOptions.SequentialScan);
                    int read = fs.Read(buf, 0, 1024);
                    if (read > 0)
                        firstLine = ExtractFirstNonEmptyLine(buf.AsSpan(0, read));
                }
                catch (UnauthorizedAccessException)
                {
                    src.Accessible = false;
                    src.MonitorEnabled = false;
                    src.StatusNote = "Access Denied (Run as Admin)";
                    Interlocked.Increment(ref deniedLocal);
                }
                catch (IOException)
                {
                    src.StatusNote = "Active / Locked Handle";
                }
                catch { }
                finally
                {
                    ArrayPool<byte>.Shared.Return(buf);
                }

                if (src.Accessible && !string.IsNullOrWhiteSpace(firstLine))
                {
                    var fmt = LogParsers.DetectFormat(path, firstLine);
                    if (!string.IsNullOrWhiteSpace(fmt))
                        src.Format = fmt;
                }

                var d = Interlocked.Increment(ref done);
                var now = Stopwatch.GetTimestamp();
                var prev = Volatile.Read(ref lastEmitTicks);
                if (now - prev >= emitIntervalTicks && Interlocked.CompareExchange(ref lastEmitTicks, now, prev) == prev)
                {
                    prog.CurrentPath = path;
                    prog.HeadersInspected = d;
                    prog.AccessDeniedCount = Volatile.Read(ref deniedBase) + Volatile.Read(ref deniedLocal);
                    prog.PercentEstimate = 86.0 + (11.0 * d / total);
                    prog.ElapsedSeconds = Math.Round(totalSw.Elapsed.TotalSeconds, 1);
                    _state.Broadcast("scan_progress", prog);
                }
            });

        accessDenied += deniedLocal;
    }

    private static string? ExtractFirstNonEmptyLine(ReadOnlySpan<byte> data)
    {
        if (data.Length >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF)
            data = data[3..];

        string text;
        if (data.Length >= 2 && data[0] == 0xFF && data[1] == 0xFE)
            text = Encoding.Unicode.GetString(data[2..]);
        else if (data.Length >= 2 && data[0] == 0xFE && data[1] == 0xFF)
            text = Encoding.BigEndianUnicode.GetString(data[2..]);
        else
            text = Encoding.UTF8.GetString(data);

        int idx = 0;
        for (int line = 0; line < 4 && idx < text.Length; line++)
        {
            int nl = text.IndexOf('\n', idx);
            var seg = nl >= 0 ? text.AsSpan(idx, nl - idx) : text.AsSpan(idx);
            var trimmed = seg.Trim();
            if (!trimmed.IsEmpty) return trimmed.ToString();
            if (nl < 0) break;
            idx = nl + 1;
        }
        return null;
    }

    private static bool NeedsHeaderPeek(string format, string ext)
        => !ext.Equals(".evtx", StringComparison.OrdinalIgnoreCase) &&
           !ext.Equals(".evt", StringComparison.OrdinalIgnoreCase) &&
           !ext.Equals(".etl", StringComparison.OrdinalIgnoreCase) &&
           !ext.Equals(".blg", StringComparison.OrdinalIgnoreCase) &&
           !ext.Equals(".dmp", StringComparison.OrdinalIgnoreCase);

    private static bool HasLogDirKeyword(string dirLower)
    {
        var withSlash = dirLower.EndsWith('\\') ? dirLower : dirLower + "\\";
        for (int i = 0; i < LogDirKeywords.Length; i++)
        {
            if (withSlash.Contains(LogDirKeywords[i], StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    private static bool ShouldSkipDirectory(string dirLower, string[] excludedTokens)
    {
        for (var i = 0; i < excludedTokens.Length; i++)
        {
            if (dirLower.Contains(excludedTokens[i], StringComparison.Ordinal)) return true;
        }
        return false;
    }

    private static bool LooksLikeLogArtifactSpan(ReadOnlySpan<char> fileName, bool dirInLogFolder)
    {
        var ext = Path.GetExtension(fileName);
        if (!ext.IsEmpty)
        {
            // Fast span extension check without string allocation for 99% of non-log files
            if (ext.Equals(".log", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".evtx", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".evt", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".etl", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".elg", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".blg", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".jsonl", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".ndjson", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".syslog", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".audit", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".err", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".trace", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".w3c", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".dmp", StringComparison.OrdinalIgnoreCase))
                return true;

            if (ext.Equals(".txt", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".csv", StringComparison.OrdinalIgnoreCase) ||
                ext.Equals(".out", StringComparison.OrdinalIgnoreCase))
            {
                if (fileName.StartsWith("powershell_transcript", StringComparison.OrdinalIgnoreCase) ||
                    fileName.StartsWith("setupapi", StringComparison.OrdinalIgnoreCase))
                    return true;

                if (fileName.Equals("readme.txt", StringComparison.OrdinalIgnoreCase) ||
                    fileName.Equals("license.txt", StringComparison.OrdinalIgnoreCase) ||
                    fileName.Equals("changelog.txt", StringComparison.OrdinalIgnoreCase))
                    return false;

                if (dirInLogFolder)
                    return true;

                for (int i = 0; i < LogTxtNameHints.Length; i++)
                {
                    var h = LogTxtNameHints[i];
                    var idx = fileName.IndexOf(h, StringComparison.OrdinalIgnoreCase);
                    if (idx < 0) continue;
                    // Check hint. or _hint or -hint boundary without allocating strings
                    if ((idx > 0 && (fileName[idx - 1] == '_' || fileName[idx - 1] == '-')) ||
                        (idx + h.Length < fileName.Length && fileName[idx + h.Length] == '.'))
                        return true;
                }
            }
        }

        // Catch rotating logs like app.log.1 or error.log.2026-12-27
        if (fileName.Contains(".log.", StringComparison.OrdinalIgnoreCase))
            return true;

        return false;
    }

    private static DiscoveredLogSource CreateFileArtifact(
        string path,
        long sizeBytes,
        DateTimeOffset lastWriteUtc,
        string driveName,
        bool forceInclude)
    {
        var ext = Path.GetExtension(path).ToLowerInvariant();
        var (kind, category, vendor, isCrit) = ClassifyFileArtifact(path);
        var note = ext == ".evtx" && path.Contains("\\winevt\\Logs\\", StringComparison.OrdinalIgnoreCase)
            ? "Backing EVTX File (Manage via Channel)"
            : "Ready";

        var format = LogParsers.DetectFormat(path, null);
        var canTailText = ext is not (".evtx" or ".evt" or ".etl" or ".blg" or ".dmp");
        var isRecent = (DateTimeOffset.UtcNow - lastWriteUtc).TotalDays <= 14;
        var id = MakeId("file", path);

        return new DiscoveredLogSource
        {
            Id = id,
            Name = Path.GetFileName(path),
            PathOrChannel = path,
            Kind = kind,
            Category = category,
            Vendor = vendor,
            Format = format,
            Drive = string.IsNullOrEmpty(driveName) ? (Path.GetPathRoot(path) ?? "") : driveName,
            SizeBytes = sizeBytes,
            OsEnabled = true,
            MonitorEnabled = canTailText && (isCrit || isRecent || forceInclude),
            Accessible = true,
            IsCritical = isCrit,
            StatusNote = note,
            LastModifiedUtc = lastWriteUtc == default ? null : lastWriteUtc.ToUniversalTime()
        };
    }

    private static List<string> TryWevtutilListChannels(out string error)
    {
        error = "";
        try
        {
            var psi = new ProcessStartInfo("wevtutil.exe")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("el");
            using var proc = Process.Start(psi);
            if (proc is null) return [];
            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();
            using var timeoutCts = new CancellationTokenSource(10000);
            try { proc.WaitForExitAsync(timeoutCts.Token).GetAwaiter().GetResult(); }
            catch (OperationCanceledException)
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                error = "wevtutil el timed out after 10s.";
                return [];
            }
            try { Task.WaitAll([stdoutTask, stderrTask], 2000); } catch { }
            var stdout = stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result : "";
            var stderr = stderrTask.IsCompletedSuccessfully ? stderrTask.Result : "";
            if (proc.ExitCode != 0)
            {
                error = stderr.Trim();
                return [];
            }
            return stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return [];
        }
    }

    /// <summary>
    /// Auto-detects the primary Windows OS installation drive root (e.g. "C:\", or "D:\" if Windows is installed there).
    /// Never hardcodes "C:\" so WLMM works accurately on any Windows 10, 11, or Server partition layout.
    /// </summary>
    public static string GetWindowsSystemDriveRoot()
    {
        try
        {
            var sysDir = Environment.SystemDirectory;
            if (!string.IsNullOrWhiteSpace(sysDir))
            {
                var root = Path.GetPathRoot(Path.GetFullPath(sysDir));
                if (!string.IsNullOrWhiteSpace(root))
                    return root.EndsWith('\\') ? root : root + "\\";
            }
        }
        catch { }

        try
        {
            var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!string.IsNullOrWhiteSpace(winDir))
            {
                var root = Path.GetPathRoot(Path.GetFullPath(winDir));
                if (!string.IsNullOrWhiteSpace(root))
                    return root.EndsWith('\\') ? root : root + "\\";
            }
        }
        catch { }

        try
        {
            var sysEnv = Environment.GetEnvironmentVariable("SystemDrive");
            if (!string.IsNullOrWhiteSpace(sysEnv))
                return sysEnv.EndsWith('\\') ? sysEnv : sysEnv + "\\";
        }
        catch { }

        return "C:\\";
    }

    public static bool IsPathOnDrive(string path, string driveRoot)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(driveRoot)) return false;
            var full = Path.GetFullPath(path);
            var root = Path.GetPathRoot(full);
            if (string.IsNullOrWhiteSpace(root)) return false;
            var normRoot = root.EndsWith('\\') ? root : root + "\\";
            var normTarget = driveRoot.EndsWith('\\') ? driveRoot : driveRoot + "\\";
            return string.Equals(normRoot, normTarget, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    public List<DriveSummary> GetEligibleDrives()
    {
        var sysRoot = GetWindowsSystemDriveRoot();
        var list = new List<DriveSummary>(1);
        DriveSummary? summary = null;

        foreach (var d in DriveInfo.GetDrives())
        {
            try
            {
                if (!string.Equals(d.Name, sysRoot, StringComparison.OrdinalIgnoreCase)) continue;
                if (!d.IsReady) continue;

                long total = 0, free = 0;
                string label = "";
                try { total = d.TotalSize; } catch { }
                try { free = d.AvailableFreeSpace; } catch { }
                try { label = d.VolumeLabel; } catch { }

                summary = new DriveSummary
                {
                    Name = d.Name,
                    DriveType = d.DriveType.ToString(),
                    Label = label,
                    TotalBytes = total,
                    FreeBytes = free
                };
                break;
            }
            catch { }
        }

        if (summary is null)
        {
            long total = 0, free = 0;
            string label = "";
            string driveType = nameof(DriveType.Fixed);
            try
            {
                var di = new DriveInfo(sysRoot);
                if (di.IsReady)
                {
                    total = di.TotalSize;
                    free = di.AvailableFreeSpace;
                    label = di.VolumeLabel;
                    driveType = di.DriveType.ToString();
                }
            }
            catch { }

            summary = new DriveSummary
            {
                Name = sysRoot,
                DriveType = driveType,
                Label = label,
                TotalBytes = total,
                FreeBytes = free
            };
        }

        list.Add(summary);
        return list;
    }

    public static string ClassifyChannelCategory(string channel)
    {
        var c = channel.ToLowerInvariant();
        if (c == "security" || c.Contains("lsa") || c.Contains("ntlm") || c.Contains("kerberos") || c.Contains("dpapi")) return "Security & Identity";
        if (c.Contains("sysmon")) return "Sysmon";
        if (c == "directory service" || c == "dfs replication" || c.Contains("active directory") || c.Contains("ad fs") || c.Contains("certificationauthority") || c.Contains("certificateservices")) return "Active Directory & PKI";
        if (c.Contains("hyper-v") || c.Contains("failoverclustering")) return "Hyper-V & Clustering";
        if (c.Contains("iis-")) return "IIS Web Server";
        if (c.Contains("dhcp-server") || c == "dhcpadminevents") return "DHCP Server";
        if (c.Contains("fileserver")) return "File Server";
        if (c.Contains("powershell")) return "PowerShell";
        if (c.Contains("defender") || c.Contains("antimalware") || c.Contains("amsi")) return "Defender & AMSI";
        if (c.Contains("applocker") || c.Contains("codeintegrity") || c.Contains("mitigations")) return "Execution Control";
        if (c.Contains("firewall") || c.Contains("tcpip") || c.Contains("network") || c.Contains("ncsi") || c.Contains("winsock") || c.Contains("dhcp")) return "Network & Firewall";
        if (c.Contains("dns")) return "DNS";
        if (c.Contains("smb") || c.Contains("winrm") || c.Contains("terminalservices") || c.Contains("remotedesktop") || c.Contains("rdp")) return "Remote & Lateral";
        if (c.Contains("wmi") || c.Contains("taskscheduler") || c.Contains("bits") || c.Contains("shell-core")) return "Persistence & Exec";
        if (c.Contains("kernel") || c.Contains("storage") || c.Contains("partition") || c.Contains("driver") || c.Contains("usb")) return "Kernel & Hardware";
        if (c.Contains("print")) return "Print Service";
        if (c.Contains("wer-") || c.Contains("reliability") || c.Contains("crash")) return "Reliability & WER";
        if (c.Contains("update") || c == "setup") return "Updates & Setup";
        if (c == "system" || c == "application" || c == "forwardedevents") return "Core Windows";
        return "Windows Subsystem";
    }

    private static (LogSourceKind Kind, string Category, string Vendor, bool IsCritical) ClassifyFileArtifact(string path)
    {
        var p = path.ToLowerInvariant();
        var ext = Path.GetExtension(p);

        if (ext == ".dmp") return (LogSourceKind.CrashDumpArtifact, "Reliability & WER", "Crash Dump", false);
        if (p.Contains("ps_transcripts") || p.Contains("powershell_transcript")) return (LogSourceKind.PowerShellTranscript, "PowerShell", "Microsoft PowerShell", true);
        if (p.Contains("pfirewall") || p.Contains("\\logfiles\\firewall")) return (LogSourceKind.SystemFileLog, "Network & Firewall", "Windows Firewall", true);
        if (p.Contains("\\windows defender\\") || p.Contains("mpcmdrun") || p.Contains("mplog")) return (LogSourceKind.SystemFileLog, "Defender & AMSI", "Microsoft Defender", true);
        if (p.Contains("\\windows\\logs\\cbs") || p.Contains("\\dism") || p.Contains("\\panther") || p.Contains("setupapi") || p.Contains("windowsupdate")) return (LogSourceKind.SystemFileLog, "Updates & Setup", "Microsoft Windows", true);
        if (p.Contains("\\winevt\\logs\\")) return (LogSourceKind.SystemFileLog, "Core Windows", "Windows Event Log Store", false);
        if (p.Contains("\\inetpub\\") || p.Contains("\\w3svc")) return (LogSourceKind.ThirdPartyFileLog, "Web & IIS", "Microsoft IIS", true);
        if (p.Contains("\\apache") || p.Contains("\\httpd")) return (LogSourceKind.ThirdPartyFileLog, "Web & IIS", "Apache HTTP", true);
        if (p.Contains("\\nginx")) return (LogSourceKind.ThirdPartyFileLog, "Web & IIS", "Nginx", true);
        if (p.Contains("mssql") || p.Contains("sql server")) return (LogSourceKind.ThirdPartyFileLog, "Databases", "SQL Server", true);
        if (p.Contains("mysql") || p.Contains("mariadb")) return (LogSourceKind.ThirdPartyFileLog, "Databases", "MySQL/MariaDB", true);
        if (p.Contains("postgres")) return (LogSourceKind.ThirdPartyFileLog, "Databases", "PostgreSQL", true);
        if (p.Contains("mongodb")) return (LogSourceKind.ThirdPartyFileLog, "Databases", "MongoDB", true);
        if (p.Contains("redis")) return (LogSourceKind.ThirdPartyFileLog, "Databases", "Redis", false);
        if (p.Contains("crowdstrike") || p.Contains("sentinelone") || p.Contains("kaspersky") || p.Contains("bitdefender") || p.Contains("norton") || p.Contains("mcafee") || p.Contains("malwarebytes"))
            return (LogSourceKind.ThirdPartyFileLog, "Security & AV/EDR", "Endpoint Security", true);
        if (p.Contains("wireguard") || p.Contains("openvpn") || p.Contains("forticlient") || p.Contains("globalprotect") || p.Contains("cisco"))
            return (LogSourceKind.ThirdPartyFileLog, "VPN & Network", "VPN Client", true);
        if (p.Contains("docker") || p.Contains("wsl") || p.Contains("kubernetes") || p.Contains("podman"))
            return (LogSourceKind.ThirdPartyFileLog, "Containers & Cloud", "Docker/WSL", false);
        if (p.Contains("\\google\\chrome") || p.Contains("\\microsoft\\edge") || p.Contains("\\mozilla\\firefox") || p.Contains("\\bravesoftware"))
            return (LogSourceKind.ThirdPartyFileLog, "Browsers", "Web Browser", false);
        if (p.Contains("vscode") || p.Contains("jetbrains") || p.Contains(".npm") || p.Contains("python") || p.Contains("dotnet") || p.Contains("nodejs") || p.Contains("\\git\\"))
            return (LogSourceKind.ThirdPartyFileLog, "Developer Tools", "Dev Runtime", false);
        if (p.Contains("vmware") || p.Contains("virtualbox") || p.Contains("hyper-v"))
            return (LogSourceKind.ThirdPartyFileLog, "Virtualization", "Hypervisor", false);
        if (p.Contains("nvidia") || p.Contains("amd") || p.Contains("intel") || p.Contains("realtek"))
            return (LogSourceKind.ThirdPartyFileLog, "Drivers & GPU", "Hardware Vendor", false);
        if (p.Contains("onedrive") || p.Contains("office") || p.Contains("teams") || p.Contains("outlook"))
            return (LogSourceKind.ThirdPartyFileLog, "Microsoft Apps", "Microsoft 365", false);
        if (p.Contains("\\windows\\"))
            return (LogSourceKind.SystemFileLog, "Windows Subsystem", "Microsoft Windows", false);
        return (LogSourceKind.ThirdPartyFileLog, "Third-Party Apps", "Third-Party", false);
    }

    public static string MakeId(string prefix, string key)
    {
        var maxBytes = Encoding.UTF8.GetMaxByteCount(key.Length);
        byte[]? rented = maxBytes > 512 ? ArrayPool<byte>.Shared.Rent(maxBytes) : null;
        try
        {
            Span<byte> utf8 = rented is not null ? rented.AsSpan(0, maxBytes) : stackalloc byte[maxBytes];
            int written = 0;
            for (int i = 0; i < key.Length; i++)
            {
                char ch = char.ToLowerInvariant(key[i]);
                if (ch < 0x80)
                    utf8[written++] = (byte)ch;
                else
                    written += Encoding.UTF8.GetBytes([ch], utf8[written..]);
            }
            Span<byte> hash = stackalloc byte[32];
            SHA256.HashData(utf8[..written], hash);
            return $"{prefix}_{Convert.ToHexStringLower(hash[..7])}";
        }
        finally
        {
            if (rented is not null) ArrayPool<byte>.Shared.Return(rented);
        }
    }
}
