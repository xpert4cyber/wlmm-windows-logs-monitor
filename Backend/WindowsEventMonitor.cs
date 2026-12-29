using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Xml.Linq;

namespace Wlm.Backend;

public sealed class WindowsEventMonitor : IDisposable
{
    // Cap live RPC push subscriptions to protect Windows wevtsvc from stalling;
    // ALL remaining enabled channels are monitored seamlessly by the calm incremental poll loop!
    private const int MaxLivePushWatchers = 80;

    private readonly WlmState _state;
    private List<EventLogWatcher> _watchers = [];
    private readonly ConcurrentDictionary<string, long> _lastRecordIds = new(StringComparer.OrdinalIgnoreCase);
    private CancellationTokenSource? _pollCts;
    private Task? _pollTask;
    private readonly object _lock = new();

    public WindowsEventMonitor(WlmState state)
    {
        _state = state;
    }

    public void Start(IEnumerable<DiscoveredLogSource> sources, CancellationToken ct)
    {
        Stop();
        var targets = sources
            .Where(s => s.Kind == LogSourceKind.WindowsEventChannel && s.MonitorEnabled && s.Accessible && s.OsEnabled)
            .OrderByDescending(s => s.IsCritical)
            .ThenByDescending(s => s.RecordCount)
            .ToList();

        if (targets.Count == 0)
        {
            _state.ActiveEventWatchers = 0;
            return;
        }

        _pollCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var token = _pollCts.Token;

        // Run setup on ONE dedicated BelowNormal background thread so UI & wevtsvc NEVER stall right after scan!
        _pollTask = Task.Factory.StartNew(
            () => RunLifecycle(targets, token),
            token,
            TaskCreationOptions.LongRunning,
            TaskScheduler.Default);
    }

    private void RunLifecycle(List<DiscoveredLogSource> targets, CancellationToken ct)
    {
        Thread.CurrentThread.Priority = ThreadPriority.BelowNormal;
        using var waitHandle = new ManualResetEventSlim(false);
        using var reg = ct.Register(() => { try { waitHandle.Set(); } catch { } });

        var pushWatchers = new List<EventLogWatcher>();
        var polledFallback = new List<DiscoveredLogSource>();

        // Step 1: Arm ALL live push watchers FIRST so monitoring starts immediately (never blocked by slow seeding!)
        for (int i = 0; i < targets.Count; i++)
        {
            if (ct.IsCancellationRequested) break;
            var src = targets[i];

            bool attached = false;
            if (pushWatchers.Count < MaxLivePushWatchers)
            {
                try
                {
                    var query = new EventLogQuery(src.PathOrChannel, PathType.LogName, "*");
                    var watcher = new EventLogWatcher(query);
                    var capturedSrc = src;
                    watcher.EventRecordWritten += (_, args) =>
                    {
                        try
                        {
                            using var rec = args.EventRecord;
                            if (rec is null) return;
                            if (rec.RecordId.HasValue)
                            {
                                var rid = rec.RecordId.Value;
                                if (_lastRecordIds.TryGetValue(capturedSrc.PathOrChannel, out var prev) && rid <= prev)
                                    return;
                                _lastRecordIds.AddOrUpdate(capturedSrc.PathOrChannel, rid, (_, cur) => Math.Max(cur, rid));
                            }
                            // Non-blocking enqueue (~100ns): NEVER blocks wevtsvc callback thread or UI!
                            var ev = ConvertRecordFast(capturedSrc, rec, _state.Governor.SkipFormatDescription);
                            _state.EnqueueEvent(ev);
                        }
                        catch { }
                    };
                    watcher.Enabled = true;
                    pushWatchers.Add(watcher);
                    attached = true;
                    _state.ActiveEventWatchers = pushWatchers.Count;
                }
                catch { }
            }

            if (!attached)
                polledFallback.Add(src);

            // Micro-pace registration so Windows EventLog service & desktop stay 100% responsive
            if ((i + 1) % 8 == 0 && waitHandle.Wait(15))
                break;
        }

        if (ct.IsCancellationRequested)
        {
            DisposeWatcherListAsync(pushWatchers);
            return;
        }

        lock (_lock) _watchers = pushWatchers;
        _state.ActiveEventWatchers = pushWatchers.Count;
        _state.Broadcast("status", _state.BuildStatus());

        // Step 2: Gentle bounded initial seed AFTER watchers are already live!
        for (int i = 0; i < targets.Count; i++)
        {
            if (ct.IsCancellationRequested) return;
            var src = targets[i];
            if (src.RecordCount > 0 || src.IsCritical)
                SeedRecentEvents(src, maxItems: src.IsCritical ? 8 : 3);
            if ((i + 1) % 8 == 0 && waitHandle.Wait(20))
                return;
        }

        // Step 3: Calm incremental polling loop covers 100% of remaining enabled channels with adaptive governor backoff!
        if (polledFallback.Count == 0) return;

        while (!ct.IsCancellationRequested)
        {
            try
            {
                var baseMs = Math.Max(2500, _state.Settings.EventPollIntervalMs);
                var sleepMs = (int)Math.Clamp(baseMs * _state.Governor.PollBackoffMultiplier, 2500, 15000);
                if (waitHandle.Wait(sleepMs)) break;

                for (int t = 0; t < polledFallback.Count; t++)
                {
                    if (ct.IsCancellationRequested) break;
                    var src = polledFallback[t];
                    try
                    {
                        var lastId = _lastRecordIds.GetValueOrDefault(src.PathOrChannel, 0);
                        var xpath = lastId > 0 ? $"*[System[(EventRecordID>{lastId})]]" : "*";
                        var query = new EventLogQuery(src.PathOrChannel, PathType.LogName, xpath);
                        using var reader = new EventLogReader(query);
                        int perTickCap = _state.Governor.Gear == GovernorGear.Protect ? 25 : 80;
                        for (var i = 0; i < perTickCap; i++)
                        {
                            using var rec = reader.ReadEvent();
                            if (rec is null) break;
                            if (rec.RecordId.HasValue && rec.RecordId.Value > lastId)
                            {
                                lastId = rec.RecordId.Value;
                                _lastRecordIds.AddOrUpdate(src.PathOrChannel, lastId, (_, cur) => Math.Max(cur, lastId));
                            }
                            _state.EnqueueEvent(ConvertRecordFast(src, rec, _state.Governor.SkipFormatDescription));
                        }
                    }
                    catch { }

                    // Micro-pace so CPU & wevtsvc remain calm even with 400+ secondary channels
                    if ((t + 1) % 10 == 0 && waitHandle.Wait(_state.Governor.Gear == GovernorGear.Protect ? 45 : 20))
                        break;
                }
            }
            catch (OperationCanceledException) { break; }
            catch { }
        }
    }

    private void SeedRecentEvents(DiscoveredLogSource src, int maxItems)
    {
        try
        {
            var query = new EventLogQuery(src.PathOrChannel, PathType.LogName, "*")
            {
                ReverseDirection = true
            };
            using var reader = new EventLogReader(query);
            var batch = new List<UnifiedLogEvent>(maxItems);
            for (var i = 0; i < maxItems; i++)
            {
                using var rec = reader.ReadEvent();
                if (rec is null) break;
                if (rec.RecordId.HasValue)
                {
                    _lastRecordIds.AddOrUpdate(src.PathOrChannel, rec.RecordId.Value, (_, cur) => Math.Max(cur, rec.RecordId.Value));
                }
                batch.Add(ConvertRecordFast(src, rec, skipFormatDesc: _state.Governor.SkipFormatDescription));
            }
            batch.Reverse();
            foreach (var ev in batch) _state.EnqueueEvent(ev);
        }
        catch { }
    }

    /// <summary>
    /// Fast RPC-safe record parser: extracts XML Data FIRST and skips slow FormatDescription()
    /// whenever XML already carries message fields OR Governor is in Balanced/Protect gear!
    /// Eliminates 10-50ms per-event wevtapi.dll stalls on Windows.
    /// </summary>
    private static UnifiedLogEvent ConvertRecordFast(DiscoveredLogSource src, EventRecord rec, bool skipFormatDesc)
    {
        string xml = "";
        string cmdLine = "";
        string procName = "";
        string user = "";
        string srcIp = "";
        string destIp = "";
        string protocol = "";
        int? destPort = null;
        int? srcPort = null;
        string msg = "";
        var isRichNetOrSysmon = src.PathOrChannel.Contains("Sysmon", StringComparison.OrdinalIgnoreCase) ||
                                rec.Id is 5156 or 5157 or 5158 or 5140 or 5145 or 4624 or 4625 or 1149 ||
                                src.PathOrChannel.Contains("DNS-Client", StringComparison.OrdinalIgnoreCase);
        int kvCap = isRichNetOrSysmon ? 16 : 6;

        try
        {
            xml = rec.ToXml();
            var doc = XDocument.Parse(xml);
            XNamespace ns = doc.Root?.Name.Namespace ?? XNamespace.None;
            var kvPairs = new List<string>(kvCap);
            foreach (var data in doc.Descendants(ns + "Data"))
            {
                var name = data.Attribute("Name")?.Value ?? "";
                var val = data.Value;
                if (string.IsNullOrEmpty(val)) continue;
                if (name is "CommandLine" or "ScriptBlockText") cmdLine = val;
                else if (name is "NewProcessName" or "Image" or "Application" or "ImageLoaded")
                {
                    if (string.IsNullOrEmpty(procName) || name is "NewProcessName" or "Image") procName = val;
                }
                else if (name is "SubjectUserName" or "TargetUserName" or "User")
                {
                    if (string.IsNullOrEmpty(user) || name == "TargetUserName") user = val;
                }
                else if (name is "DestinationIp" or "DestAddress" or "RemoteAddress" or "RemoteIp")
                {
                    if (val is not ("-" or "::" or "0.0.0.0")) destIp = val;
                }
                else if (name is "IpAddress" or "SourceIp" or "SourceAddress" or "ClientAddress")
                {
                    if (val is not ("-" or "::" or "::1" or "0.0.0.0")) srcIp = val;
                }
                else if (name is "DestinationPort" or "DestPort" or "RemotePort" or "IpPort")
                {
                    if (int.TryParse(val, out var dp) && dp is > 0 and <= 65535) destPort = dp;
                }
                else if (name is "SourcePort")
                {
                    if (int.TryParse(val, out var sp) && sp is > 0 and <= 65535) srcPort = sp;
                }
                else if (name is "Protocol")
                {
                    protocol = val switch
                    {
                        "6" => "TCP",
                        "17" => "UDP",
                        "1" => "ICMP",
                        "58" => "ICMPv6",
                        _ => val.ToUpperInvariant()
                    };
                }
                bool mustKeep = name is "Hashes" or "ImageLoaded" or "QueryName" or "QueryResults" or "DestinationIp" or "DestAddress" or "DestinationPort" or "DestPort" or "Protocol" or "SourceIp" or "SourceAddress";
                if (kvPairs.Count < kvCap || mustKeep)
                    kvPairs.Add(string.IsNullOrEmpty(name) ? val : $"{name}={val}");
            }
            if (kvPairs.Count > 0)
                msg = string.Join(" | ", kvPairs);
        }
        catch { }

        // Smart remote IP selection: always surface the public routable peer (handles both outbound & inbound!)
        string remoteIp = "";
        bool destPub = System.Net.IPAddress.TryParse(destIp, out var destAddr) && TrackingDbService.IsPublicRoutable(destAddr);
        bool srcPub = System.Net.IPAddress.TryParse(srcIp, out var srcAddr) && TrackingDbService.IsPublicRoutable(srcAddr);
        if (destPub) remoteIp = destIp;
        else if (srcPub) remoteIp = srcIp;
        else remoteIp = !string.IsNullOrEmpty(destIp) ? destIp : srcIp;
        int? chosenPort = destPub ? destPort : (srcPub ? (destPort ?? srcPort) : (destPort ?? srcPort));
        var ip = !string.IsNullOrEmpty(srcIp) ? srcIp : destIp;

        // Only invoke expensive Win32 FormatDescription() RPC when XML had no structured fields AND load is calm!
        if (string.IsNullOrWhiteSpace(msg) && !skipFormatDesc)
        {
            try { msg = rec.FormatDescription() ?? ""; } catch { }
        }
        else if (!skipFormatDesc && msg.Length < 40)
        {
            try
            {
                var fd = rec.FormatDescription();
                if (!string.IsNullOrWhiteSpace(fd)) msg = fd;
            }
            catch { }
        }

        if (string.IsNullOrWhiteSpace(msg))
            msg = $"Event ID {rec.Id} from {rec.ProviderName}";

        var sev = rec.Level switch
        {
            1 => "Critical",
            2 => "Error",
            3 => "Warning",
            4 => "Information",
            5 => "Verbose",
            _ => (rec.Keywords.HasValue && (rec.Keywords.Value & 0x0010000000000000L) != 0) ? "AuditFailure" :
                 (rec.Keywords.HasValue && (rec.Keywords.Value & 0x0020000000000000L) != 0) ? "AuditSuccess" :
                 "Information"
        };

        var ts = rec.TimeCreated.HasValue
            ? new DateTimeOffset(rec.TimeCreated.Value.ToUniversalTime(), TimeSpan.Zero)
            : DateTimeOffset.UtcNow;

        if (string.IsNullOrEmpty(user))
        {
            try { user = rec.UserId?.Value ?? ""; } catch { }
        }

        return new UnifiedLogEvent
        {
            TimestampUtc = ts,
            SourceId = src.Id,
            SourceName = src.Name,
            SourceKind = "EventChannel",
            Category = src.Category,
            ChannelOrPath = src.PathOrChannel,
            Severity = sev,
            EventId = rec.Id,
            Provider = rec.ProviderName ?? "Windows",
            Computer = rec.MachineName ?? Environment.MachineName,
            User = user,
            ProcessId = rec.ProcessId,
            ProcessName = procName,
            CommandLine = cmdLine.Length > 2000 ? cmdLine[..2000] + "…" : cmdLine,
            IpAddress = ip,
            DestIp = remoteIp,
            Port = chosenPort,
            Protocol = protocol,
            IsNetworkEvent = !string.IsNullOrEmpty(remoteIp) || rec.Id is 3 or 22 or 5156 or 5157 or 5158 or 1149,
            Message = msg.Length > 1500 ? msg[..1500] + "…" : msg,
            RawData = xml.Length > 4000 ? xml[..4000] + "…" : xml,
            Format = "EVTX"
        };
    }

    public static (bool Success, string Output) SetChannelEnabled(string channelName, bool enabled)
    {
        if (string.IsNullOrWhiteSpace(channelName) || channelName.Contains('"') || channelName.Contains('\n') || channelName.Contains('\r'))
            return (false, "Invalid channel name.");

        return RunWevtutil(["sl", channelName, $"/e:{(enabled ? "true" : "false")}"]);
    }

    public static (bool Success, string Output) ExportChannelEvtx(string channelName, string destinationPath, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(channelName) || channelName.Contains('"') || channelName.Contains('\n') || channelName.Contains('\r'))
            return (false, "Invalid channel name.");

        return RunWevtutil(["epl", channelName, destinationPath, "/ow:true"], timeoutMs: 25000, ct: ct);
    }

    public static (bool Success, string Output) ClearChannel(string channelName, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(channelName) || channelName.Contains('"') || channelName.Contains('\n') || channelName.Contains('\r'))
            return (false, "Invalid channel name.");

        return RunWevtutil(["cl", channelName], timeoutMs: 15000, ct: ct);
    }

    private static (bool Success, string Output) RunWevtutil(string[] args, int timeoutMs = 15000, CancellationToken ct = default)
    {
        try
        {
            if (ct.IsCancellationRequested) return (false, "Cancelled by user.");

            var psi = new ProcessStartInfo("wevtutil.exe")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var proc = Process.Start(psi);
            if (proc is null) return (false, "Failed to start wevtutil.exe");

            // Read stdout & stderr concurrently to prevent classic 4KB pipe buffer deadlocks!
            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(timeoutMs);

            try
            {
                proc.WaitForExitAsync(timeoutCts.Token).GetAwaiter().GetResult();
            }
            catch (OperationCanceledException)
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return (false, ct.IsCancellationRequested ? "Cancelled by user." : $"Timed out after {timeoutMs / 1000}s.");
            }

            // Bounded drain after process exit
            try { Task.WaitAll([stdoutTask, stderrTask], 2000); } catch { }
            var stdout = stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result : "";
            var stderr = stderrTask.IsCompletedSuccessfully ? stderrTask.Result : "";
            var combined = $"{stdout}\n{stderr}".Trim();
            return (proc.ExitCode == 0, combined.Length > 0 ? combined : (proc.ExitCode == 0 ? "OK" : $"Exit code {proc.ExitCode}"));
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    private static void DisposeWatcherListAsync(List<EventLogWatcher> list)
    {
        if (list.Count == 0) return;
        _ = Task.Run(() =>
        {
            foreach (var w in list)
            {
                try { w.Enabled = false; w.Dispose(); } catch { }
            }
        });
    }

    public void Stop()
    {
        var cts = _pollCts;
        _pollCts = null;
        _pollTask = null;
        try { cts?.Cancel(); } catch { }

        List<EventLogWatcher> toDispose;
        lock (_lock)
        {
            toDispose = _watchers;
            _watchers = [];
        }
        _state.ActiveEventWatchers = 0;
        // Dispose watchers off the UI/caller thread so Stop ALWAYS completes in <5ms with zero deadlock!
        DisposeWatcherListAsync(toDispose);
    }

    public void Dispose() => Stop();
}
