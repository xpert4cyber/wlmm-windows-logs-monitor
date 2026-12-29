using System.Collections.Concurrent;
using System.IO;
using System.Text;

namespace Wlm.Backend;

public sealed class FileLogMonitor : IDisposable
{
    // Cap active kernel FSW directory handles to stay light on the OS;
    // ALL remaining files are seamlessly monitored by the metadata-only BelowNormal sweep!
    private const int MaxFswDirectories = 150;

    private readonly WlmState _state;
    private readonly ConcurrentDictionary<string, long> _offsets = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, long> _lastWriteTicks = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, string> _lastTailLine = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, long> _lastCheckTick = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, long> _lastFswTick = new(StringComparer.OrdinalIgnoreCase);
    private List<FileSystemWatcher> _dirWatchers = [];
    private readonly SemaphoreSlim _fswGate = new(2, 2);
    private CancellationTokenSource? _cts;
    private Task? _pollTask;
    private List<DiscoveredLogSource> _targets = [];
    private HashSet<string> _fswCoveredDirs = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lock = new();

    public FileLogMonitor(WlmState state)
    {
        _state = state;
    }

    public void Start(IEnumerable<DiscoveredLogSource> sources, CancellationToken ct)
    {
        Stop();
        _targets = sources
            .Where(s => s.Kind is LogSourceKind.ThirdPartyFileLog or LogSourceKind.SystemFileLog or LogSourceKind.PowerShellTranscript)
            .Where(s => s.MonitorEnabled && s.Accessible && s.Format is not ("EVTX" or "ETL" or "PerfMon" or "CrashDump"))
            .OrderByDescending(s => s.IsCritical)
            .ThenByDescending(s => s.LastModifiedUtc ?? DateTimeOffset.MinValue)
            .ToList();

        if (_targets.Count == 0)
        {
            _state.ActiveFileWatchers = 0;
            return;
        }

        // Run FSW binding + initial seed + calm fallback sweep on ONE dedicated BelowNormal thread
        // (never blocks Start() even if a mapped/network directory is slow or unreachable!)
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var token = _cts.Token;
        _pollTask = Task.Factory.StartNew(
            () => SeedAndCalmPollLoop(token),
            token,
            TaskCreationOptions.LongRunning,
            TaskScheduler.Default);
    }

    private void SeedAndCalmPollLoop(CancellationToken ct)
    {
        Thread.CurrentThread.Priority = ThreadPriority.BelowNormal;
        using var waitHandle = new ManualResetEventSlim(false);
        using var reg = ct.Register(() => { try { waitHandle.Set(); } catch { } });

        var targets = _targets;

        // Step 0: Attach lightweight FSW watchers off the caller thread so UI & Start() return immediately
        var dirs = targets
            .Select(t => Path.GetDirectoryName(t.PathOrChannel))
            .Where(d => !string.IsNullOrWhiteSpace(d))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(MaxFswDirectories)
            .ToList();

        var coveredDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var watchers = new List<FileSystemWatcher>(dirs.Count);
        var mapByPath = new Dictionary<string, DiscoveredLogSource>(StringComparer.OrdinalIgnoreCase);
        foreach (var t in targets) mapByPath.TryAdd(t.PathOrChannel, t);

        foreach (var dir in dirs)
        {
            if (ct.IsCancellationRequested) break;
            try
            {
                if (!Directory.Exists(dir!)) continue;
                var fsw = new FileSystemWatcher(dir!)
                {
                    NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.FileName,
                    IncludeSubdirectories = false,
                    InternalBufferSize = 16384,
                    EnableRaisingEvents = true
                };
                fsw.Changed += (_, e) =>
                {
                    if (!mapByPath.TryGetValue(e.FullPath, out var src)) return;

                    var now = Environment.TickCount64;
                    var minGap = _state.Governor.Gear == GovernorGear.Protect ? 1000L : 250L;
                    var prev = _lastFswTick.GetOrAdd(e.FullPath, 0);
                    if (now - prev < minGap) return;
                    _lastFswTick[e.FullPath] = now;

                    if (!_fswGate.Wait(0)) return;
                    _ = Task.Run(() =>
                    {
                        try { ReadNewBytesIfChanged(src, maxLines: _state.Governor.Gear == GovernorGear.Protect ? 25 : 60); }
                        finally { _fswGate.Release(); }
                    });
                };
                watchers.Add(fsw);
                coveredDirs.Add(dir!);
                _state.ActiveFileWatchers = watchers.Count;
            }
            catch { }
        }

        if (ct.IsCancellationRequested)
        {
            foreach (var w in watchers) { try { w.EnableRaisingEvents = false; w.Dispose(); } catch { } }
            return;
        }

        lock (_lock) _dirWatchers = watchers;
        _fswCoveredDirs = coveredDirs;
        _state.ActiveFileWatchers = watchers.Count;
        _state.Broadcast("status", _state.BuildStatus());

        // Step 1: Gentle paced tail seed so monitoring starts instantly with zero disk/UI hang
        for (int i = 0; i < targets.Count; i++)
        {
            if (ct.IsCancellationRequested) return;
            var src = targets[i];
            SeedTail(src, maxLines: src.IsCritical ? 10 : 3);
            if ((i + 1) % 20 == 0 && waitHandle.Wait(15))
                return;
        }

        // Step 2: Calm metadata-only sweep (zero FileStream opens on unchanged files!)
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var baseSleep = Math.Max(1500, _state.Settings.TailPollIntervalMs);
                var sleepMs = (int)Math.Clamp(baseSleep * _state.Governor.PollBackoffMultiplier, 1500, 12000);
                if (waitHandle.Wait(sleepMs)) break;

                var now = Environment.TickCount64;
                var fswSafetyMs = (long)(10_000 * _state.Governor.PollBackoffMultiplier);
                var uncoveredIntervalMs = (long)Math.Max(2500, _state.Settings.TailPollIntervalMs * _state.Governor.PollBackoffMultiplier);

                var covered = _fswCoveredDirs;
                int checkedCount = 0;

                for (int i = 0; i < targets.Count; i++)
                {
                    if (ct.IsCancellationRequested) break;
                    var src = targets[i];
                    var dir = Path.GetDirectoryName(src.PathOrChannel);
                    bool isCovered = dir is not null && covered.Contains(dir);
                    long last = _lastCheckTick.GetValueOrDefault(src.PathOrChannel, 0);
                    if (now - last < (isCovered ? fswSafetyMs : uncoveredIntervalMs))
                        continue;

                    ReadNewBytesIfChanged(src, maxLines: _state.Governor.Gear == GovernorGear.Protect ? 25 : 60);
                    checkedCount++;

                    if (checkedCount % 30 == 0 && waitHandle.Wait(_state.Governor.Gear == GovernorGear.Protect ? 35 : 15))
                        break;
                }
            }
            catch (OperationCanceledException) { break; }
            catch { }
        }
    }

    private void SeedTail(DiscoveredLogSource src, int maxLines)
    {
        try
        {
            var path = src.PathOrChannel;
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.SequentialScan);
            var len = fs.Length;
            _lastCheckTick[path] = Environment.TickCount64;
            try { _lastWriteTicks[path] = File.GetLastWriteTimeUtc(path).Ticks; } catch { }
            if (len == 0)
            {
                _offsets[path] = 0;
                _lastTailLine[path] = "";
                return;
            }

            var readBytes = Math.Min(len, Math.Min(_state.Settings.MaxFileTailReadBytes, 32768));
            var startPos = len - readBytes;
            fs.Seek(startPos, SeekOrigin.Begin);

            using var sr = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            if (startPos > 0) sr.ReadLine();

            var lines = new List<string>();
            string? ln;
            while ((ln = sr.ReadLine()) is not null)
            {
                if (!string.IsNullOrWhiteSpace(ln)) lines.Add(ln);
            }

            _offsets[path] = len;
            _lastTailLine[path] = lines.Count > 0 ? lines[^1] : "";

            foreach (var line in lines.TakeLast(maxLines))
            {
                var ev = LogParsers.ParseLine(src, line);
                if (ev is not null) _state.EnqueueEvent(ev);
            }
        }
        catch { }
    }

    private void ReadNewBytesIfChanged(DiscoveredLogSource src, int maxLines)
    {
        try
        {
            var path = src.PathOrChannel;
            _lastCheckTick[path] = Environment.TickCount64;

            // Metadata-only check (GetFileAttributesEx) — does NOT open a file handle or trigger AV scan-on-open!
            var fi = new FileInfo(path);
            if (!fi.Exists) return;
            var len = fi.Length;
            var mtimeTicks = fi.LastWriteTimeUtc.Ticks;
            var offset = _offsets.GetOrAdd(path, len);
            var prevTicks = _lastWriteTicks.GetOrAdd(path, mtimeTicks);

            bool sameSizeRewrite = len == offset && len > 0 && mtimeTicks != prevTicks;
            if (len == offset && !sameSizeRewrite) return;

            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.SequentialScan);
            len = fs.Length;
            if (len < offset || sameSizeRewrite) offset = 0; // Log rotation, truncation, or same-size overwrite
            if (len == offset)
            {
                _lastWriteTicks[path] = mtimeTicks;
                return;
            }

            var delta = Math.Min(len - offset, Math.Min(_state.Settings.MaxFileTailReadBytes, 262144));
            var seekPos = len - delta;
            fs.Seek(seekPos, SeekOrigin.Begin);

            using var sr = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            if (seekPos > offset) sr.ReadLine();

            var lines = new List<string>();
            string? ln;
            while ((ln = sr.ReadLine()) is not null)
            {
                if (!string.IsNullOrWhiteSpace(ln)) lines.Add(ln);
            }

            _offsets[path] = len;
            _lastWriteTicks[path] = mtimeTicks;

            var newestLine = lines.Count > 0 ? lines[^1] : "";
            if (sameSizeRewrite && _lastTailLine.TryGetValue(path, out var prevTail) && string.Equals(newestLine, prevTail, StringComparison.Ordinal))
                return;
            _lastTailLine[path] = newestLine;

            foreach (var line in lines.TakeLast(maxLines))
            {
                var ev = LogParsers.ParseLine(src, line);
                if (ev is not null) _state.EnqueueEvent(ev);
            }
        }
        catch { }
    }

    public static List<string> ReadPreviewLines(string path, int maxLines = 120)
    {
        var result = new List<string>();
        try
        {
            if (!File.Exists(path)) return result;
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var readCap = Math.Min(fs.Length, 131072);
            var start = Math.Max(0, fs.Length - readCap);
            fs.Seek(start, SeekOrigin.Begin);
            var rawBytes = new byte[readCap];
            int totalRead = 0;
            while (totalRead < rawBytes.Length)
            {
                int n = fs.Read(rawBytes, totalRead, rawBytes.Length - totalRead);
                if (n <= 0) break;
                totalRead += n;
            }
            if (totalRead == 0) return result;

            int controlBytes = 0;
            for (int i = 0; i < totalRead; i++)
            {
                byte b = rawBytes[i];
                if (b == 0 || (b < 0x20 && b is not (0x09 or 0x0A or 0x0D))) controlBytes++;
            }
            bool looksBinary = totalRead > 0 && (double)controlBytes / totalRead > 0.04;

            var text = Encoding.UTF8.GetString(rawBytes, 0, totalRead);
            var lines = text.Split(["\r\n", "\n", "\r"], StringSplitOptions.None);
            int startIdx = start > 0 && lines.Length > 1 ? 1 : 0;

            if (looksBinary)
            {
                result.Add("[Note: Binary / LevelDB log format detected — non-printable control bytes rendered as '·' for safe preview]");
                result.Add("");
            }

            foreach (var raw in lines.Skip(startIdx))
            {
                if (looksBinary)
                {
                    var sb = new StringBuilder(raw.Length);
                    foreach (var ch in raw)
                    {
                        if (ch == '\uFFFD' || ch == '\0' || (ch < ' ' && ch != '\t'))
                            sb.Append('·');
                        else
                            sb.Append(ch);
                    }
                    result.Add(sb.ToString());
                }
                else
                {
                    result.Add(raw);
                }
            }
            var limit = Math.Clamp(maxLines, 1, 500);
            if (looksBinary && result.Count > limit + 2)
            {
                var header = result.Take(2).ToList();
                header.AddRange(result.TakeLast(limit));
                return header;
            }
            return result.TakeLast(limit).ToList();
        }
        catch (Exception ex)
        {
            return [$"[Error reading file: {ex.Message}]"];
        }
    }

    public void Stop()
    {
        var cts = _cts;
        _cts = null;
        _pollTask = null;
        try { cts?.Cancel(); } catch { }

        List<FileSystemWatcher> toDispose;
        lock (_lock)
        {
            toDispose = _dirWatchers;
            _dirWatchers = [];
        }
        _fswCoveredDirs = new(StringComparer.OrdinalIgnoreCase);
        _state.ActiveFileWatchers = 0;

        if (toDispose.Count > 0)
        {
            _ = Task.Run(() =>
            {
                foreach (var w in toDispose)
                {
                    try { w.EnableRaisingEvents = false; w.Dispose(); } catch { }
                }
            });
        }
    }

    public void Dispose()
    {
        Stop();
        _fswGate.Dispose();
    }
}
