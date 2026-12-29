using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Wlm.Backend;

public sealed class WlmAuditTrail
{
    private readonly object _lock = new();
    private readonly string _auditFile;
    private readonly List<WlmAuditEntry> _entries = [];
    private string _lastHash = new string('0', 64);
    private long _nextIndex = 1;

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public string AuditFilePath => _auditFile;
    public string DataRoot { get; }

    public WlmAuditTrail()
    {
        DataRoot = ResolveWritableRoot();
        var dir = Path.Combine(DataRoot, "audit");
        Directory.CreateDirectory(dir);
        _auditFile = Path.Combine(dir, "wlmm-audit.jsonl");
        LoadExisting();
    }

    public static string ResolveWritableRoot()
    {
        var preferred = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "WLMM");
        try
        {
            Directory.CreateDirectory(preferred);
            var probe = Path.Combine(preferred, ".write-probe");
            File.WriteAllText(probe, "ok");
            File.Delete(probe);
            return preferred;
        }
        catch
        {
            var fallback = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WLMM");
            Directory.CreateDirectory(fallback);
            return fallback;
        }
    }

    private void LoadExisting()
    {
        lock (_lock)
        {
            if (!File.Exists(_auditFile)) return;
            foreach (var line in File.ReadLines(_auditFile))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                try
                {
                    var entry = JsonSerializer.Deserialize<WlmAuditEntry>(line, JsonOpts);
                    if (entry is not null)
                    {
                        _entries.Add(entry);
                        _lastHash = entry.EntryHash;
                        _nextIndex = Math.Max(_nextIndex, entry.Index + 1);
                    }
                }
                catch
                {
                    // Corrupted line will be detected by VerifyChain()
                }
            }
        }
    }

    public WlmAuditEntry Record(string action, string target, string outcome, string details = "")
    {
        lock (_lock)
        {
            var now = DateTimeOffset.UtcNow;
            var actor = $"{Environment.UserDomainName}\\{Environment.UserName}";
            var idx = _nextIndex++;
            var prev = _lastHash;
            var hash = ComputeHash(idx, now, actor, action, target, outcome, details, prev);

            var entry = new WlmAuditEntry
            {
                Index = idx,
                TimestampUtc = now,
                Actor = actor,
                Action = action,
                Target = target,
                Outcome = outcome,
                Details = details,
                PrevHash = prev,
                EntryHash = hash
            };

            _entries.Add(entry);
            _lastHash = hash;

            try
            {
                var line = JsonSerializer.Serialize(entry, JsonOpts);
                File.AppendAllText(_auditFile, line + Environment.NewLine, Encoding.UTF8);
            }
            catch
            {
                // Keep in-memory record even if disk temporarily fails
            }

            if (_entries.Count > 2000)
            {
                _entries.RemoveAt(0);
            }
            return entry;
        }
    }

    public List<WlmAuditEntry> GetRecent(int take = 200)
    {
        lock (_lock)
        {
            return _entries.TakeLast(Math.Clamp(take, 1, 2000)).Reverse().ToList();
        }
    }

    public sealed record IntegrityCheckResult(bool Valid, long TotalRecords, long? BrokenAtIndex, string Message)
    {
        public override string ToString() => $"{(Valid ? "✓" : "✗")} {Message}";
    }

    public IntegrityCheckResult VerifyIntegrity()
    {
        lock (_lock)
        {
            if (!File.Exists(_auditFile))
            {
                return new IntegrityCheckResult(true, 0, null, "Audit chain initialized (empty).");
            }

            string expectedPrev = new string('0', 64);
            long count = 0;
            foreach (var line in File.ReadLines(_auditFile))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                count++;
                WlmAuditEntry? e;
                try
                {
                    e = JsonSerializer.Deserialize<WlmAuditEntry>(line, JsonOpts);
                }
                catch
                {
                    return new IntegrityCheckResult(false, count, count, $"Corrupt JSON line at record {count}.");
                }
                if (e is null)
                {
                    return new IntegrityCheckResult(false, count, count, $"Null entry at record {count}.");
                }
                if (!string.Equals(e.PrevHash, expectedPrev, StringComparison.Ordinal))
                {
                    return new IntegrityCheckResult(false, count, e.Index, $"Hash chain mismatch at index {e.Index}.");
                }
                var recomputed = ComputeHash(e.Index, e.TimestampUtc, e.Actor, e.Action, e.Target, e.Outcome, e.Details, e.PrevHash);
                if (!string.Equals(recomputed, e.EntryHash, StringComparison.Ordinal))
                {
                    return new IntegrityCheckResult(false, count, e.Index, $"Entry hash tampered at index {e.Index}.");
                }
                expectedPrev = e.EntryHash;
            }
            return new IntegrityCheckResult(true, count, null, $"Integrity verified across {count} hash-chained audit record(s).");
        }
    }

    private static string ComputeHash(long idx, DateTimeOffset ts, string actor, string action, string target, string outcome, string details, string prevHash)
    {
        var payload = $"{idx}|{ts:o}|{actor}|{action}|{target}|{outcome}|{details}|{prevHash}";
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(payload));
        return Convert.ToHexStringLower(bytes);
    }
}
