using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Principal;
using System.Text.Json;
using System.Threading.Channels;

namespace Wlm.Backend;

public sealed class WlmState
{
    private readonly object _eventLock = new();
    private readonly object _sourceLock = new();
    private readonly object _alertLock = new();
    private readonly object _epsLock = new();

    private readonly LinkedList<UnifiedLogEvent> _events = new();
    private readonly Dictionary<long, UnifiedLogEvent> _eventBySeq = new();
    private readonly Dictionary<string, DiscoveredLogSource> _sources = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, ThreatAlert> _alertsByRule = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<ThreatAlert> _alerts = new();
    private readonly LinkedList<EpsPoint> _epsHistory = new();
    private readonly Dictionary<string, int> _severityCounts = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _categoryCounts = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<Guid, Channel<string>> _sseClients = new();
    private readonly List<UnifiedLogEvent> _pendingSseEvents = [];
    private readonly object _pendingLock = new();
    private readonly Channel<UnifiedLogEvent> _ingestQueue = Channel.CreateBounded<UnifiedLogEvent>(new BoundedChannelOptions(4096)
    {
        FullMode = BoundedChannelFullMode.DropOldest,
        SingleReader = true,
        SingleWriter = false
    });
    private long _droppedUnderLoad;
    private double _cachedMemMb;
    private int _sourceCountCached;
    private int _enabledSourceCountCached;
    private int _channelCountCached;
    private int _artifactCountCached;
    private long _artifactBytesCached;
    private long _lastEventFlushTicks;

    private readonly string _settingsFile;
    private readonly Process _selfProcess = Process.GetCurrentProcess();
    private TimeSpan _lastCpuTime;
    private DateTime _lastCpuSampleUtc = DateTime.UtcNow;
    private double _lastCpuPercent;
    private long _eventsThisSecond;
    private int _alertsThisSecond;
    private long _nextSeq = 1;
    private long _totalIngested;
    private double _currentEps;
    private readonly DateTimeOffset _startedUtc = DateTimeOffset.UtcNow;
    private readonly CancellationTokenSource _bgCts = new();

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = false
    };

    public bool IsAdmin { get; }
    public string DataRoot { get; }
    public string CsrfToken { get; }
    public WlmAuditTrail AuditTrail { get; }
    public AdaptiveLoadGovernor Governor { get; } = new();
    public long DroppedUnderLoad => Interlocked.Read(ref _droppedUnderLoad);
    public int IngestQueueDepth => _ingestQueue.Reader.CanCount ? _ingestQueue.Reader.Count : 0;
    public WlmSettings Settings { get; private set; }
    public MonitoringPhase Phase { get; set; } = MonitoringPhase.Idle;
    public DateTimeOffset? MonitoringStartedUtc { get; set; }
    public ScanProgress ScanProgress { get; } = new();
    public List<DriveSummary> Drives { get; set; } = [];
    public int ActiveFileWatchers { get; set; }
    public int ActiveEventWatchers { get; set; }
    public bool EnterpriseLoggingActive { get; set; }
    public string EnterpriseStatusLabel { get; set; } = "DISABLED";
    public CancellationTokenSource? ActivePipelineCts { get; set; }
    public event Action<string, object>? UiEvent;
    private readonly object _netLock = new();
    private readonly LinkedList<UnifiedLogEvent> _networkEvents = new();
    private readonly HashSet<string> _uniquePublicIps = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _uniqueCountries = new(StringComparer.OrdinalIgnoreCase);
    private int _maliciousNetCount;
    private int _proxyTorNetCount;
    private long _lastNetNotifyTicks;

    public Func<UnifiedLogEvent, UnifiedLogEvent>? GeoEnricher { get; set; }
    public Func<UnifiedLogEvent, ThreatAlert?>? ThreatEvaluator { get; set; }
    public Action<UnifiedLogEvent, ThreatAlert?>? IntelligenceObserver { get; set; }

    public WlmState(WlmAuditTrail auditTrail, string csrfToken)
    {
        AuditTrail = auditTrail;
        DataRoot = auditTrail.DataRoot;
        CsrfToken = csrfToken;
        IsAdmin = CheckIsAdmin();
        _lastCpuTime = _selfProcess.TotalProcessorTime;
        _settingsFile = Path.Combine(DataRoot, "settings.json");
        Settings = LoadSettings();
        if (string.IsNullOrWhiteSpace(Settings.TranscriptDirectory))
        {
            Settings.TranscriptDirectory = Path.Combine(DataRoot, "PS_Transcripts");
        }

        _ = Task.Run(FlushLoopAsync);
        _ = Task.Factory.StartNew(IngestConsumerLoop, _bgCts.Token, TaskCreationOptions.LongRunning, TaskScheduler.Default);
    }

    private static bool CheckIsAdmin()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    private WlmSettings LoadSettings()
    {
        try
        {
            if (File.Exists(_settingsFile))
            {
                var json = File.ReadAllText(_settingsFile);
                var loaded = JsonSerializer.Deserialize<WlmSettings>(json, JsonOptions);
                if (loaded is not null) return loaded;
            }
        }
        catch { }
        return new WlmSettings();
    }

    public void SaveSettings(WlmSettings updated)
    {
        updated.MaxEventsInMemory = Math.Clamp(updated.MaxEventsInMemory, 1000, 2_000_000);
        updated.MaxScanDepth = Math.Max(0, updated.MaxScanDepth); // 0 = Unlimited
        updated.TailPollIntervalMs = Math.Clamp(updated.TailPollIntervalMs, 100, 10000);
        updated.EventPollIntervalMs = Math.Clamp(updated.EventPollIntervalMs, 250, 15000);
        updated.MaxFileTailReadBytes = Math.Clamp(updated.MaxFileTailReadBytes, 16384, 64 * 1024 * 1024);
        Settings = updated;
        try
        {
            File.WriteAllText(_settingsFile, JsonSerializer.Serialize(updated, new JsonSerializerOptions(JsonOptions) { WriteIndented = true }));
        }
        catch { }
        Broadcast("settings", updated);
    }

    public void ReplaceSources(IEnumerable<DiscoveredLogSource> newSources)
    {
        lock (_sourceLock)
        {
            var prevPrefs = _sources.ToDictionary(kv => kv.Key, kv => (Enabled: kv.Value.MonitorEnabled, Accessible: kv.Value.Accessible), StringComparer.OrdinalIgnoreCase);
            _sources.Clear();
            foreach (var s in newSources)
            {
                // Preserve user toggle preferences, but DO NOT keep a newly accessible channel disabled
                // just because an earlier non-admin scan lacked permission to read it!
                if (prevPrefs.TryGetValue(s.Id, out var prev) && prev.Accessible)
                {
                    s.MonitorEnabled = prev.Enabled && s.Accessible;
                }
                _sources[s.Id] = s;
            }
            RecomputeSourceStatsLocked();
        }
        Broadcast("sources_updated", new { count = GetSourceCount() });
    }

    private void RecomputeSourceStatsLocked()
    {
        int total = 0, enabled = 0, channels = 0, artifacts = 0;
        long bytes = 0;
        foreach (var s in _sources.Values)
        {
            total++;
            if (s.MonitorEnabled) enabled++;
            if (s.Kind == LogSourceKind.WindowsEventChannel) channels++;
            else artifacts++;
            bytes += s.SizeBytes;
        }
        _sourceCountCached = total;
        _enabledSourceCountCached = enabled;
        _channelCountCached = channels;
        _artifactCountCached = artifacts;
        _artifactBytesCached = bytes;
    }

    public List<DiscoveredLogSource> GetSources()
    {
        lock (_sourceLock)
        {
            return _sources.Values.OrderByDescending(s => s.IsCritical).ThenBy(s => s.Kind).ThenBy(s => s.Name).ToList();
        }
    }

    public DiscoveredLogSource? GetSource(string id)
    {
        lock (_sourceLock)
        {
            return _sources.TryGetValue(id, out var src) ? src : null;
        }
    }

    public int GetSourceCount()
    {
        lock (_sourceLock) return _sources.Count;
    }

    public void UpsertSource(DiscoveredLogSource src)
    {
        lock (_sourceLock)
        {
            _sources[src.Id] = src;
            RecomputeSourceStatsLocked();
        }
    }

    public bool RemoveSource(string id)
    {
        lock (_sourceLock)
        {
            var removed = _sources.Remove(id);
            if (removed) RecomputeSourceStatsLocked();
            return removed;
        }
    }

    /// <summary>
    /// Ultra-fast lock-free bounded ingest path for live watchers (returns in ~100ns).
    /// Prevents EventLogWatcher / FileSystemWatcher callbacks from blocking or deadlocking UI.
    /// </summary>
    public void EnqueueEvent(UnifiedLogEvent raw)
    {
        if (Governor.DropVerboseUnderStorm && raw.Severity == "Verbose")
        {
            Interlocked.Increment(ref _droppedUnderLoad);
            return;
        }
        if (IngestQueueDepth >= 4096)
            Interlocked.Increment(ref _droppedUnderLoad);
        if (!_ingestQueue.Writer.TryWrite(raw))
            Interlocked.Increment(ref _droppedUnderLoad);
    }

    private void IngestConsumerLoop()
    {
        Thread.CurrentThread.Priority = ThreadPriority.BelowNormal;
        var reader = _ingestQueue.Reader;
        int burstCount = 0;
        try
        {
            while (!_bgCts.IsCancellationRequested)
            {
                if (!reader.WaitToReadAsync(_bgCts.Token).AsTask().GetAwaiter().GetResult())
                    break;

                while (reader.TryRead(out var ev))
                {
                    IngestEvent(ev);
                    burstCount++;

                    // Smart yield during heavy storms so WPF UI thread & Windows OS always stay responsive
                    var yieldEvery = Governor.Gear switch
                    {
                        GovernorGear.Protect => 20,
                        GovernorGear.Balanced => 50,
                        _ => 120
                    };
                    if (burstCount % yieldEvery == 0)
                    {
                        Thread.Sleep(Governor.Gear == GovernorGear.Protect ? 8 : 2);
                    }
                }
            }
        }
        catch (OperationCanceledException) { }
        catch { }
    }

    public UnifiedLogEvent IngestEvent(UnifiedLogEvent raw)
    {
        var seq = Interlocked.Increment(ref _nextSeq) - 1;
        var ev = raw with { Seq = seq };

        if (GeoEnricher is not null)
        {
            try { ev = GeoEnricher(ev); } catch { }
        }

        ThreatAlert? alert = null;
        if (ThreatEvaluator is not null)
        {
            try
            {
                alert = ThreatEvaluator(ev);
                if (alert is not null)
                {
                    ev = ev with { ThreatRuleId = alert.RuleId, MitreId = alert.MitreTechnique };
                    RecordAlert(alert);
                }
            }
            catch { }
        }

        if (IntelligenceObserver is not null)
        {
            try { IntelligenceObserver(ev, alert); } catch { }
        }

        if (ev.IsNetworkEvent)
        {
            lock (_netLock)
            {
                _networkEvents.AddFirst(ev);
                while (_networkEvents.Count > 8000) _networkEvents.RemoveLast();
                if (!string.IsNullOrEmpty(ev.CountryCode)) _uniqueCountries.Add(ev.CountryCode);
                if (ev.IpRiskLabel is "CRITICAL" or "HIGH" or "ELEVATED" or "LOW")
                {
                    var keyIp = !string.IsNullOrEmpty(ev.DestIp) ? ev.DestIp : ev.IpAddress;
                    if (!string.IsNullOrEmpty(keyIp)) _uniquePublicIps.Add(keyIp);
                }
                if (ev.IpRiskLabel is "CRITICAL" or "HIGH") _maliciousNetCount++;
                if (!string.IsNullOrEmpty(ev.ProxyThreat)) _proxyTorNetCount++;
            }

            // Coalesced instant UI signal (~5 Hz max) so the Global Geo Map updates in real time without storm lag
            var nowTicks = Environment.TickCount64;
            var prevTicks = Interlocked.Read(ref _lastNetNotifyTicks);
            if (nowTicks - prevTicks >= 180 &&
                Interlocked.CompareExchange(ref _lastNetNotifyTicks, nowTicks, prevTicks) == prevTicks)
            {
                try { UiEvent?.Invoke("network_event", ev); } catch { }
            }
        }

        lock (_eventLock)
        {
            _events.AddFirst(ev);
            _eventBySeq[ev.Seq] = ev;
            _severityCounts[ev.Severity] = _severityCounts.GetValueOrDefault(ev.Severity) + 1;
            _categoryCounts[ev.Category] = _categoryCounts.GetValueOrDefault(ev.Category) + 1;

            var max = Settings.MaxEventsInMemory;
            while (_events.Count > max)
            {
                var last = _events.Last;
                if (last is null) break;
                var removed = last.Value;
                _events.RemoveLast();
                _eventBySeq.Remove(removed.Seq);
                if (_severityCounts.TryGetValue(removed.Severity, out var sc) && sc > 0)
                    _severityCounts[removed.Severity] = sc - 1;
                if (_categoryCounts.TryGetValue(removed.Category, out var cc) && cc > 0)
                    _categoryCounts[removed.Category] = cc - 1;
            }
        }

        Interlocked.Increment(ref _totalIngested);
        Interlocked.Increment(ref _eventsThisSecond);

        if (!_sseClients.IsEmpty)
        {
            lock (_pendingLock)
            {
                _pendingSseEvents.Add(ev);
                if (_pendingSseEvents.Count > 250)
                {
                    _pendingSseEvents.RemoveRange(0, _pendingSseEvents.Count - 250);
                }
            }
        }

        return ev;
    }

    public void RecordAlert(ThreatAlert alert)
    {
        ThreatAlert outgoing;
        bool isNewAlert = false;
        lock (_alertLock)
        {
            var key = $"{alert.RuleId}|{alert.SourceName}";
            if (_alertsByRule.TryGetValue(key, out var existing) &&
                existing.TriageStatus == "Open" &&
                (alert.DetectedUtc - existing.LastSeenUtc).TotalMinutes < 5)
            {
                existing.HitCount++;
                existing.LastSeenUtc = alert.DetectedUtc;
                outgoing = existing;
            }
            else
            {
                _alertsByRule[key] = alert;
                _alerts.Insert(0, alert);
                if (_alerts.Count > 100_000) _alerts.RemoveAt(_alerts.Count - 1);
                outgoing = alert;
                isNewAlert = true;
            }
        }
        Interlocked.Increment(ref _alertsThisSecond);
        Broadcast("alert", outgoing);
        if (isNewAlert) Broadcast("alert_new", outgoing);
    }

    public (int Total, int UniquePublicIps, int Countries, int Malicious, int ProxyOrTor) GetNetworkSummary()
    {
        lock (_netLock)
            return (_networkEvents.Count, _uniquePublicIps.Count, _uniqueCountries.Count, _maliciousNetCount, _proxyTorNetCount);
    }

    public List<string> GetObservedCountries()
    {
        lock (_netLock)
            return _uniqueCountries.OrderBy(c => c, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public List<UnifiedLogEvent> QueryNetworkEvents(
        out int totalMatched,
        string? search = null,
        string? riskFilter = null,
        string? country = null,
        bool threatsOnly = false,
        bool publicOnly = false,
        int take = 600)
    {
        lock (_netLock)
        {
            IEnumerable<UnifiedLogEvent> q = _networkEvents;
            if (publicOnly)
                q = q.Where(e => e.IpRiskLabel is "CRITICAL" or "HIGH" or "ELEVATED" or "LOW");
            if (threatsOnly)
                q = q.Where(e => e.IpRiskLabel is "CRITICAL" or "HIGH" || !string.IsNullOrEmpty(e.ProxyThreat) || e.ThreatRuleId is not null);
            if (!string.IsNullOrWhiteSpace(riskFilter) && !riskFilter.Equals("All", StringComparison.OrdinalIgnoreCase))
                q = q.Where(e => e.IpRiskLabel.Equals(riskFilter, StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrWhiteSpace(country) && !country.Equals("All Countries", StringComparison.OrdinalIgnoreCase))
                q = q.Where(e => e.CountryCode.Equals(country, StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrWhiteSpace(search))
            {
                var term = search.Trim();
                q = q.Where(e =>
                    e.IpAddress.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    e.DestIp.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    e.GeoSummary.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    e.AsnInfo.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    e.ProxyThreat.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    e.SourceName.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    e.Message.Contains(term, StringComparison.OrdinalIgnoreCase));
            }
            var list = q.ToList();
            totalMatched = list.Count;
            return (take <= 0 || list.Count <= take) ? list : list.Take(take).ToList();
        }
    }

    public int GetOpenAlertCount()
    {
        lock (_alertLock)
            return _alerts.Count(a => a.TriageStatus is "Open" or "Investigating");
    }

    public List<ThreatAlert> GetAlerts(string? severity = null, string? status = null, int take = 250)
    {
        lock (_alertLock)
        {
            IEnumerable<ThreatAlert> q = _alerts;
            if (!string.IsNullOrWhiteSpace(severity) && !severity.Equals("All", StringComparison.OrdinalIgnoreCase))
                q = q.Where(a => a.Severity.Equals(severity, StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrWhiteSpace(status) && !status.Equals("All", StringComparison.OrdinalIgnoreCase))
                q = q.Where(a => a.TriageStatus.Equals(status, StringComparison.OrdinalIgnoreCase));
            return (take <= 0 ? q : q.Take(take)).ToList();
        }
    }

    public bool UpdateAlertStatus(string alertId, string newStatus)
    {
        var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Open", "Investigating", "Resolved", "FalsePositive" };
        if (!allowed.Contains(newStatus)) return false;
        lock (_alertLock)
        {
            var a = _alerts.FirstOrDefault(x => x.Id == alertId);
            if (a is null) return false;
            a.TriageStatus = newStatus;
            Broadcast("alert", a);
            return true;
        }
    }

    public bool ToggleBookmark(long seq)
    {
        lock (_eventLock)
        {
            if (!_eventBySeq.TryGetValue(seq, out var ev)) return false;
            ev.Bookmarked = !ev.Bookmarked;
            return ev.Bookmarked;
        }
    }

    /// <summary>
    /// Fast O(take) read for Dashboard stream — NEVER copies all 50,000 events under lock!
    /// </summary>
    public List<UnifiedLogEvent> QueryLatestEvents(out int totalBuffered, int take = 80)
    {
        lock (_eventLock)
        {
            totalBuffered = _events.Count;
            var cap = Math.Min(totalBuffered, Math.Max(1, take));
            var result = new List<UnifiedLogEvent>(cap);
            var node = _events.First;
            while (node is not null && result.Count < cap)
            {
                result.Add(node.Value);
                node = node.Next;
            }
            return result;
        }
    }

    public List<UnifiedLogEvent> QueryEvents(
        out int totalMatched,
        string? search = null,
        string? severity = null,
        string? category = null,
        string? sourceKind = null,
        string? sourceId = null,
        int? eventId = null,
        bool bookmarkedOnly = false,
        bool threatsOnly = false,
        int skip = 0,
        int take = 200)
    {
        bool unfiltered = !bookmarkedOnly && !threatsOnly && !eventId.HasValue &&
            (string.IsNullOrWhiteSpace(severity) || severity.Equals("All", StringComparison.OrdinalIgnoreCase)) &&
            (string.IsNullOrWhiteSpace(category) || category.Equals("All", StringComparison.OrdinalIgnoreCase)) &&
            (string.IsNullOrWhiteSpace(sourceKind) || sourceKind.Equals("All", StringComparison.OrdinalIgnoreCase)) &&
            string.IsNullOrWhiteSpace(sourceId) &&
            string.IsNullOrWhiteSpace(search);

        if (unfiltered && skip == 0 && take > 0)
            return QueryLatestEvents(out totalMatched, take);

        lock (_eventLock)
        {
            IEnumerable<UnifiedLogEvent> q = _events;
            if (bookmarkedOnly) q = q.Where(e => e.Bookmarked);
            if (threatsOnly) q = q.Where(e => e.ThreatRuleId is not null);
            if (eventId.HasValue) q = q.Where(e => e.EventId == eventId.Value);
            if (!string.IsNullOrWhiteSpace(severity) && !severity.Equals("All", StringComparison.OrdinalIgnoreCase))
                q = q.Where(e => e.Severity.Equals(severity, StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrWhiteSpace(category) && !category.Equals("All", StringComparison.OrdinalIgnoreCase))
                q = q.Where(e => e.Category.Equals(category, StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrWhiteSpace(sourceKind) && !sourceKind.Equals("All", StringComparison.OrdinalIgnoreCase))
                q = q.Where(e => e.SourceKind.Equals(sourceKind, StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrWhiteSpace(sourceId))
                q = q.Where(e => e.SourceId.Equals(sourceId, StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrWhiteSpace(search))
            {
                var term = search.Trim();
                q = q.Where(e =>
                    e.Message.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    e.SourceName.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    e.Provider.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    e.CommandLine.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    e.User.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    e.ChannelOrPath.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    (e.EventId.HasValue && e.EventId.Value.ToString().Contains(term)));
            }

            var list = q.ToList();
            totalMatched = list.Count;
            if (skip > 0) list = list.Skip(skip).ToList();
            return take <= 0 ? list : list.Take(take).ToList();
        }
    }

    public List<UnifiedLogEvent> SnapshotAllEvents()
    {
        lock (_eventLock) return _events.ToList();
    }

    public void ClearBufferedEvents()
    {
        lock (_eventLock)
        {
            _events.Clear();
            _eventBySeq.Clear();
            _severityCounts.Clear();
            _categoryCounts.Clear();
        }
        lock (_netLock)
        {
            _networkEvents.Clear();
            _uniquePublicIps.Clear();
            _uniqueCountries.Clear();
            _maliciousNetCount = 0;
            _proxyTorNetCount = 0;
        }
        Broadcast("events_cleared", new { clearedUtc = DateTimeOffset.UtcNow });
    }

    public TelemetryStatusResponse BuildStatus()
    {
        Dictionary<string, int> sevCopy;
        Dictionary<string, int> catCopy;
        int buffered;
        lock (_eventLock)
        {
            sevCopy = new Dictionary<string, int>(_severityCounts, StringComparer.OrdinalIgnoreCase);
            catCopy = new Dictionary<string, int>(_categoryCounts, StringComparer.OrdinalIgnoreCase);
            buffered = _events.Count;
        }

        int openAlerts, critAlerts;
        lock (_alertLock)
        {
            openAlerts = _alerts.Count(a => a.TriageStatus is "Open" or "Investigating");
            critAlerts = _alerts.Count(a => a.TriageStatus is "Open" or "Investigating" && a.Severity is "Critical" or "High");
        }

        List<EpsPoint> epsCopy;
        lock (_epsLock) epsCopy = _epsHistory.ToList();

        int totalSrc, enabledSrc, chSrc, artSrc;
        long artBytes;
        lock (_sourceLock)
        {
            totalSrc = _sourceCountCached;
            enabledSrc = _enabledSourceCountCached;
            chSrc = _channelCountCached;
            artSrc = _artifactCountCached;
            artBytes = _artifactBytesCached;
        }

        return new TelemetryStatusResponse
        {
            Phase = Phase.ToString(),
            IsAdmin = IsAdmin,
            MachineName = Environment.MachineName,
            OsVersion = Environment.OSVersion.VersionString,
            UserName = $"{Environment.UserDomainName}\\{Environment.UserName}",
            Version = "2.0.0",
            TotalSources = totalSrc,
            EnabledSources = enabledSrc,
            EventChannelsCount = chSrc,
            ThirdPartyArtifactsCount = artSrc,
            TotalEventsBuffered = buffered,
            TotalEventsIngested = Interlocked.Read(ref _totalIngested),
            EventsPerSecond = Math.Round(_currentEps, 1),
            OpenAlertsCount = openAlerts,
            CriticalAlertsCount = critAlerts,
            TotalArtifactBytes = artBytes,
            ActiveFileWatchers = ActiveFileWatchers,
            ActiveEventWatchers = ActiveEventWatchers,
            CpuPercent = Math.Round(_lastCpuPercent, 1),
            MemoryMb = _cachedMemMb,
            UptimeSeconds = Math.Round((DateTimeOffset.UtcNow - _startedUtc).TotalSeconds, 0),
            EnterpriseLoggingActive = EnterpriseLoggingActive,
            MonitoringStartedUtc = MonitoringStartedUtc,
            Scan = ScanProgress,
            SeverityCounts = sevCopy,
            CategoryCounts = catCopy,
            Drives = Drives,
            EpsHistory = epsCopy
        };
    }

    public (Guid ClientId, ChannelReader<string> Reader) SubscribeSse()
    {
        var id = Guid.NewGuid();
        var ch = Channel.CreateBounded<string>(new BoundedChannelOptions(256)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false
        });
        _sseClients[id] = ch;
        return (id, ch.Reader);
    }

    public void UnsubscribeSse(Guid id)
    {
        if (_sseClients.TryRemove(id, out var ch))
            ch.Writer.TryComplete();
    }

    public void Broadcast(string type, object payload)
    {
        try { UiEvent?.Invoke(type, payload); } catch { }
        if (_sseClients.IsEmpty) return;
        var json = JsonSerializer.Serialize(new SseEnvelope { Type = type, Payload = payload }, JsonOptions);
        var frame = $"data: {json}\n\n";
        foreach (var ch in _sseClients.Values)
        {
            ch.Writer.TryWrite(frame);
        }
    }

    private async Task FlushLoopAsync()
    {
        var tick = 0;
        while (!_bgCts.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(250, _bgCts.Token);
                tick++;

                List<UnifiedLogEvent>? batch = null;
                lock (_pendingLock)
                {
                    if (_pendingSseEvents.Count > 0)
                    {
                        batch = _pendingSseEvents.ToList();
                        _pendingSseEvents.Clear();
                    }
                }
                if (batch is not null && batch.Count > 0)
                {
                    Broadcast("events_batch", batch);
                }

                if (tick % 4 == 0) // Every 1 second (samples process CPU/RAM off the UI thread & updates Load Governor!)
                {
                    var evSec = Interlocked.Exchange(ref _eventsThisSecond, 0);
                    var alSec = Interlocked.Exchange(ref _alertsThisSecond, 0);
                    _currentEps = evSec;

                    try
                    {
                        _selfProcess.Refresh();
                        _cachedMemMb = Math.Round(_selfProcess.WorkingSet64 / (1024.0 * 1024.0), 1);
                        var nowCpu = _selfProcess.TotalProcessorTime;
                        var nowWall = DateTime.UtcNow;
                        var wallMs = (nowWall - _lastCpuSampleUtc).TotalMilliseconds;
                        if (wallMs > 100)
                        {
                            var cpuMs = (nowCpu - _lastCpuTime).TotalMilliseconds;
                            _lastCpuPercent = Math.Clamp((cpuMs / (wallMs * Environment.ProcessorCount)) * 100.0, 0, 100);
                            _lastCpuTime = nowCpu;
                            _lastCpuSampleUtc = nowWall;
                        }
                    }
                    catch { }

                    Governor.Update(_lastCpuPercent, _cachedMemMb, evSec, IngestQueueDepth);

                    // Keep event flush timestamp sane even during idle periods
                    Interlocked.Exchange(ref _lastEventFlushTicks, Environment.TickCount64);

                    var pt = new EpsPoint
                    {
                        UnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                        Eps = evSec,
                        Alerts = alSec
                    };
                    lock (_epsLock)
                    {
                        _epsHistory.AddLast(pt);
                        while (_epsHistory.Count > 120) _epsHistory.RemoveFirst();
                    }

                    if (!_sseClients.IsEmpty)
                    {
                        Broadcast("heartbeat", new
                        {
                            phase = Phase.ToString(),
                            eps = evSec,
                            alerts = alSec,
                            totalIngested = Interlocked.Read(ref _totalIngested),
                            scan = ScanProgress,
                            cpu = Math.Round(_lastCpuPercent, 1)
                        });
                    }
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch { }
        }
    }

    public void Shutdown()
    {
        _bgCts.Cancel();
        _ingestQueue.Writer.TryComplete();
        ActivePipelineCts?.Cancel();
        foreach (var id in _sseClients.Keys.ToList()) UnsubscribeSse(id);
    }
}
