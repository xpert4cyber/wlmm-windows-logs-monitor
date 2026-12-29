using System.Collections.Concurrent;
using System.Text;
using System.Text.RegularExpressions;

namespace Wlm.Backend;

public sealed record IntelligenceAnomaly
{
    public required string Id { get; init; }
    public required DateTimeOffset DetectedUtc { get; init; }
    public required string Kind { get; init; } // "StatisticalBurst" | "Novelty" | "OffHours" | "CompromisePattern" | "Obfuscation"
    public required string Severity { get; init; } // "Critical" | "High" | "Medium" | "Low"
    public required string SourceName { get; init; }
    public required string Title { get; init; }
    public required string Evidence { get; init; }
    public double Score { get; init; }
}

public sealed record DecodedPayloadRecord
{
    public required string Id { get; init; }
    public required DateTimeOffset DetectedUtc { get; init; }
    public required long EventSeq { get; init; }
    public required string SourceName { get; init; }
    public required string EncodingType { get; init; }
    public required double ShannonEntropy { get; init; }
    public required string Flags { get; init; }
    public required string RiskLevel { get; init; }
    public required string OriginalSnippet { get; init; }
    public required string DecodedText { get; init; }
}

public sealed record AttackChainIncident
{
    public required string Id { get; init; }
    public required DateTimeOffset StartedUtc { get; init; }
    public DateTimeOffset LastSeenUtc { get; set; }
    public required string Severity { get; init; }
    public required string Scope { get; init; } // host / IP / user / source
    public required string Title { get; init; }
    public required List<string> Tactics { get; init; }
    public required List<string> RuleIds { get; init; }
    public required int RiskScore { get; init; }
    public required string Narrative { get; init; }
    public required string Playbook { get; init; }
}

public sealed record LogClusterItem
{
    public required string Template { get; init; }
    public required string Severity { get; init; }
    public required string TopSource { get; init; }
    public int Count { get; init; }
    public int RecentCount { get; init; }
    public string Trend { get; init; } = "→ Steady";
    public DateTimeOffset FirstSeenUtc { get; init; }
    public DateTimeOffset LastSeenUtc { get; init; }
}

public sealed record SmartRecommendation
{
    public required string Priority { get; init; } // "P1" | "P2" | "P3" | "OK"
    public required string Title { get; init; }
    public required string Reason { get; init; }
    public required string ActionRoute { get; init; } // "configure" | "threats" | "posture" | "events"
    public required string ActionLabel { get; init; }
}

public sealed record IntelligenceSnapshot
{
    public DateTimeOffset ComputedUtc { get; init; } = DateTimeOffset.UtcNow;
    public int RiskScore { get; init; } // 0..100
    public string RiskLevel { get; init; } = "LOW"; // "LOW" | "ELEVATED" | "HIGH" | "CRITICAL"
    public int TotalEventsAnalyzed { get; init; }
    public int UniqueTemplates { get; init; }
    public double SignalToNoiseRatio { get; init; }
    public int BaselineSourcesLearned { get; init; }
    public int BaselineMatureSources { get; init; }
    public int AttackChainsCount { get; init; }
    public int AnomaliesCount { get; init; }
    public int DecodedPayloadsCount { get; init; }
    public List<AttackChainIncident> AttackChains { get; init; } = [];
    public List<IntelligenceAnomaly> Anomalies { get; init; } = [];
    public List<DecodedPayloadRecord> DecodedPayloads { get; init; } = [];
    public List<LogClusterItem> NoiseClusters { get; init; } = [];
    public List<SmartRecommendation> Recommendations { get; init; } = [];
}

/// <summary>
/// 100% local, zero-external-API, explainable Cybersecurity Intelligence Engine.
/// Combines:
///   1. Welford online statistical baselining + Z-score burst detection (O(1) memory)
///   2. Safe Base64 UTF-16LE PowerShell decoder + Shannon entropy &amp; obfuscation analyzer
///   3. Multi-stage MITRE ATT&amp;CK kill-chain correlator (rolling 15m windows)
///   4. Brute-force -> successful logon compromise pattern detector
///   5. Rare / first-time-seen novelty profiler (providers, IPs, user-writable paths)
///   6. Off-hours privileged action behavioral scoring
///   7. Template-based root-cause noise clustering &amp; adaptive risk/recommendation engine
/// </summary>
public sealed partial class LogIntelligenceEngine
{
    private readonly object _stateLock = new();
    private readonly Dictionary<string, SourceStats> _sourceStats = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, ClusterState> _clusters = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, AttackChainIncident> _chainsByScope = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<ThreatAlert>> _recentAlertsByHost = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<IntelligenceAnomaly> _anomalies = [];
    private readonly List<DecodedPayloadRecord> _decodedPayloads = [];
    private readonly HashSet<string> _seenProviders = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _seenAdminIps = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _seenProcesses = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _recentAnomalyCooldown = new(StringComparer.OrdinalIgnoreCase);
    private int _eventsObserved;
    private IntelligenceSnapshot? _cachedSnap;
    private long _cachedSnapTick;
    private int _cachedRiskScore;
    private string _cachedRiskLevel = "LOW";

    private static readonly int[] PrivilegedEventIds = [4672, 4720, 4728, 4732, 4756, 7045, 4697, 4698, 4702, 1102, 4719, 5001, 5010];

    [GeneratedRegex(@"(?:-enc|-encodedcommand|-e)\s+([A-Za-z0-9+/=]{20,})", RegexOptions.IgnoreCase)]
    private static partial Regex PsBase64ArgRegex();

    [GeneratedRegex(@"FromBase64String\(\s*['""]([A-Za-z0-9+/=]{20,})['""]\s*\)", RegexOptions.IgnoreCase)]
    private static partial Regex DotNetBase64Regex();

    [GeneratedRegex(@"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")]
    private static partial Regex GuidRegex();

    [GeneratedRegex(@"\b0x[0-9a-fA-F]+\b")]
    private static partial Regex HexRegex();

    [GeneratedRegex(@"\b(?:\d{1,3}\.){3}\d{1,3}\b")]
    private static partial Regex IpRegex();

    [GeneratedRegex(@"\b\d{2,}\b")]
    private static partial Regex NumberRegex();

    [GeneratedRegex(@"(?:\\temp\\|\\appdata\\local\\temp\\|\\users\\public\\|\\downloads\\|\\\$recycle\.bin\\|\\windows\\temp\\)", RegexOptions.IgnoreCase)]
    private static partial Regex WritableExecPathRegex();

    [GeneratedRegex(@"(invoke-expression|\biex\b|downloadstring|downloadfile|webclient|mimikatz|sekurlsa|lsass|vssadmin|wbadmin|bcdedit|amsiutils|amsiinitfailed|tcpclient|http://|https://|schtasks|reg\s+add)", RegexOptions.IgnoreCase)]
    private static partial Regex MaliciousDecodedRegex();

    private sealed class SourceStats
    {
        public long CurrentMinuteKey;
        public int CurrentMinuteCount;
        public int WindowsCompleted;
        public double Mean;
        public double M2;
        public double StdDev => WindowsCompleted > 1 ? Math.Sqrt(M2 / (WindowsCompleted - 1)) : 0;

        public void CommitWindow(int count)
        {
            WindowsCompleted++;
            double delta = count - Mean;
            Mean += delta / WindowsCompleted;
            double delta2 = count - Mean;
            M2 += delta * delta2;
        }
    }

    private sealed class ClusterState
    {
        public required string Template;
        public required string Severity;
        public required string TopSource;
        public int TotalCount;
        public int PrevWindowCount;
        public int CurrWindowCount;
        public long WindowKey;
        public DateTimeOffset FirstSeenUtc;
        public DateTimeOffset LastSeenUtc;
    }

    /// <summary>
    /// Fast O(1)-amortized observation hook invoked on every ingested event (safe for steady-state monitoring).
    /// </summary>
    public void Observe(UnifiedLogEvent ev, ThreatAlert? triggeredAlert)
    {
        var countNow = Interlocked.Increment(ref _eventsObserved);
        var minKey = ev.TimestampUtc.ToUnixTimeSeconds() / 60;

        // 1. Safe Base64 payload decoding + Shannon entropy / obfuscation scan (outside lock)
        DecodedPayloadRecord? decoded = AnalyzePayload(ev);

        lock (_stateLock)
        {
            if (decoded is not null)
            {
                _decodedPayloads.Insert(0, decoded);
                if (_decodedPayloads.Count > 200) _decodedPayloads.RemoveAt(_decodedPayloads.Count - 1);
                AddAnomalyLocked(new IntelligenceAnomaly
                {
                    Id = $"anm_{Guid.NewGuid():N}"[..16],
                    DetectedUtc = ev.TimestampUtc,
                    Kind = "Obfuscation",
                    Severity = decoded.RiskLevel,
                    SourceName = ev.SourceName,
                    Title = decoded.EncodingType.Contains("Decoded")
                        ? $"Decoded Hidden Payload ({decoded.EncodingType})"
                        : $"High-Entropy / Obfuscated Payload (H={decoded.ShannonEntropy:0.00})",
                    Evidence = decoded.Flags + " | " + (decoded.DecodedText.Length > 180 ? decoded.DecodedText[..180] + "…" : decoded.DecodedText),
                    Score = decoded.RiskLevel == "Critical" ? 30 : 20
                }, cooldownKey: $"obf|{ev.SourceName}|{decoded.Flags}", ev.TimestampUtc, cooldownMinutes: 2);
            }

            // 2. Welford online statistical baselining + Z-score anomaly burst detection
            if (!_sourceStats.TryGetValue(ev.SourceName, out var stats))
            {
                if (_sourceStats.Count < 600)
                {
                    stats = new SourceStats { CurrentMinuteKey = minKey };
                    _sourceStats[ev.SourceName] = stats;
                }
            }
            if (stats is not null)
            {
                if (stats.CurrentMinuteKey != minKey)
                {
                    if (stats.CurrentMinuteCount > 0)
                    {
                        var finishedCount = stats.CurrentMinuteCount;
                        if (stats.WindowsCompleted >= 8)
                        {
                            var std = Math.Max(2.0, stats.StdDev);
                            var z = (finishedCount - stats.Mean) / std;
                            if (z >= 3.2 && finishedCount >= 12)
                            {
                                AddAnomalyLocked(new IntelligenceAnomaly
                                {
                                    Id = $"anm_{Guid.NewGuid():N}"[..16],
                                    DetectedUtc = ev.TimestampUtc,
                                    Kind = "StatisticalBurst",
                                    Severity = z >= 6.0 ? "High" : "Medium",
                                    SourceName = ev.SourceName,
                                    Title = $"Statistical Volume Spike (Z={z:0.0})",
                                    Evidence = $"{finishedCount} events/min vs learned baseline {stats.Mean:0.0} ± {stats.StdDev:0.0} over {stats.WindowsCompleted} windows.",
                                    Score = Math.Min(25, z * 2.5)
                                }, cooldownKey: $"burst|{ev.SourceName}", ev.TimestampUtc, cooldownMinutes: 3);
                            }
                        }
                        stats.CommitWindow(finishedCount);
                    }
                    stats.CurrentMinuteKey = minKey;
                    stats.CurrentMinuteCount = 1;
                }
                else
                {
                    stats.CurrentMinuteCount++;
                }
            }

            // 3. Novelty / first-time-seen profiler (after initial 120-event baseline warmup)
            bool mature = countNow > 120;
            if (!string.IsNullOrWhiteSpace(ev.Provider))
            {
                bool isNew = _seenProviders.Count < 500 && _seenProviders.Add(ev.Provider);
                if (mature && isNew && ev.Severity is "Critical" or "Error" or "Warning" or "AuditFailure")
                {
                    AddAnomalyLocked(new IntelligenceAnomaly
                    {
                        Id = $"anm_{Guid.NewGuid():N}"[..16],
                        DetectedUtc = ev.TimestampUtc,
                        Kind = "Novelty",
                        Severity = "Low",
                        SourceName = ev.SourceName,
                        Title = $"First-Time-Seen Event Provider: {ev.Provider}",
                        Evidence = $"New provider emitted {ev.Severity} (ID {ev.EventId?.ToString() ?? "—"}) after {countNow} baseline events.",
                        Score = 6
                    }, cooldownKey: $"prov|{ev.Provider}", ev.TimestampUtc, cooldownMinutes: 30);
                }
            }

            if (ev.EventId is 4624 or 4672 && !string.IsNullOrWhiteSpace(ev.IpAddress) && ev.IpAddress is not ("-" or "::1" or "127.0.0.1"))
            {
                bool isNewIp = _seenAdminIps.Count < 300 && _seenAdminIps.Add(ev.IpAddress);
                if (mature && isNewIp)
                {
                    AddAnomalyLocked(new IntelligenceAnomaly
                    {
                        Id = $"anm_{Guid.NewGuid():N}"[..16],
                        DetectedUtc = ev.TimestampUtc,
                        Kind = "Novelty",
                        Severity = "Medium",
                        SourceName = ev.SourceName,
                        Title = $"First-Time-Seen Logon Source IP: {ev.IpAddress}",
                        Evidence = $"Account '{ev.User}' authenticated from previously unseen IP {ev.IpAddress} (Event {ev.EventId}).",
                        Score = 14
                    }, cooldownKey: $"ip|{ev.IpAddress}", ev.TimestampUtc, cooldownMinutes: 30);
                }
            }

            if (!string.IsNullOrWhiteSpace(ev.ProcessName) && WritableExecPathRegex().IsMatch(ev.ProcessName))
            {
                if (_seenProcesses.Count < 400) _seenProcesses.Add(ev.ProcessName);
                AddAnomalyLocked(new IntelligenceAnomaly
                {
                    Id = $"anm_{Guid.NewGuid():N}"[..16],
                    DetectedUtc = ev.TimestampUtc,
                    Kind = "Novelty",
                    Severity = "High",
                    SourceName = ev.SourceName,
                    Title = "Execution From User-Writable Path",
                    Evidence = $"{ev.ProcessName} spawned under user '{ev.User}'. Cmd: {Shorten(ev.CommandLine, 160)}",
                    Score = 18
                }, cooldownKey: $"wpath|{ev.ProcessName}", ev.TimestampUtc, cooldownMinutes: 5);
            }

            // 4. Off-hours privileged / high-risk activity behavioral scorer (22:00 - 05:59 local time)
            var localHour = ev.TimestampUtc.ToLocalTime().Hour;
            if ((localHour >= 22 || localHour < 6) && ev.EventId.HasValue && PrivilegedEventIds.Contains(ev.EventId.Value))
            {
                AddAnomalyLocked(new IntelligenceAnomaly
                {
                    Id = $"anm_{Guid.NewGuid():N}"[..16],
                    DetectedUtc = ev.TimestampUtc,
                    Kind = "OffHours",
                    Severity = ev.EventId is 1102 or 4719 or 5001 ? "High" : "Medium",
                    SourceName = ev.SourceName,
                    Title = $"Off-Hours Privileged Action (Event {ev.EventId})",
                    Evidence = $"Occurred at {ev.TimestampUtc.ToLocalTime():HH:mm} local time by '{ev.User}': {Shorten(ev.Message, 140)}",
                    Score = ev.EventId is 1102 or 4719 or 5001 ? 18 : 10
                }, cooldownKey: $"offh|{ev.EventId}|{ev.User}", ev.TimestampUtc, cooldownMinutes: 15);
            }

            // 5. Smart root-cause message clustering (Errors, Warnings, Criticals, AuditFailures)
            if (ev.Severity is "Critical" or "Error" or "Warning" or "AuditFailure")
            {
                var template = NormalizeTemplate(ev.Message);
                if (!string.IsNullOrWhiteSpace(template))
                {
                    var key = $"{ev.Severity}|{template}";
                    if (_clusters.TryGetValue(key, out var cl))
                    {
                        cl.TotalCount++;
                        cl.LastSeenUtc = ev.TimestampUtc;
                        if (cl.WindowKey != minKey)
                        {
                            cl.PrevWindowCount = cl.CurrWindowCount;
                            cl.CurrWindowCount = 1;
                            cl.WindowKey = minKey;
                        }
                        else cl.CurrWindowCount++;
                    }
                    else if (_clusters.Count < 450)
                    {
                        _clusters[key] = new ClusterState
                        {
                            Template = template,
                            Severity = ev.Severity,
                            TopSource = ev.SourceName,
                            TotalCount = 1,
                            CurrWindowCount = 1,
                            WindowKey = minKey,
                            FirstSeenUtc = ev.TimestampUtc,
                            LastSeenUtc = ev.TimestampUtc
                        };
                    }
                }
            }

            // 6. Multi-stage MITRE ATT&CK Kill-Chain Correlator (15-minute rolling window)
            if (triggeredAlert is not null)
            {
                CorrelateKillChainLocked(ev, triggeredAlert);
            }
        }
    }

    private void AddAnomalyLocked(IntelligenceAnomaly anomaly, string cooldownKey, DateTimeOffset ts, int cooldownMinutes)
    {
        if (_recentAnomalyCooldown.TryGetValue(cooldownKey, out var last) && (ts - last).TotalMinutes < cooldownMinutes)
            return;
        _recentAnomalyCooldown[cooldownKey] = ts;
        if (_recentAnomalyCooldown.Count > 1000) _recentAnomalyCooldown.Clear();

        _anomalies.Insert(0, anomaly);
        if (_anomalies.Count > 250) _anomalies.RemoveAt(_anomalies.Count - 1);
    }

    private void CorrelateKillChainLocked(UnifiedLogEvent ev, ThreatAlert alert)
    {
        var scope = !string.IsNullOrWhiteSpace(ev.Computer) ? ev.Computer : ev.SourceName;
        if (!_recentAlertsByHost.TryGetValue(scope, out var list))
        {
            list = [];
            _recentAlertsByHost[scope] = list;
        }
        var cutoff = alert.DetectedUtc.AddMinutes(-15);
        list.RemoveAll(a => a.DetectedUtc < cutoff);
        list.Add(alert);

        var distinctTactics = list.Select(a => a.MitreTactic).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var distinctRules = list.Select(a => a.RuleId).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        if (distinctTactics.Count < 2 && distinctRules.Count < 3) return;

        int rawScore = Math.Min(100,
            distinctTactics.Count * 18 +
            list.Count(a => a.Severity == "Critical") * 18 +
            list.Count(a => a.Severity == "High") * 10 +
            distinctRules.Count * 5);

        string sev = rawScore >= 80 ? "Critical" : rawScore >= 55 ? "High" : rawScore >= 35 ? "Medium" : "Low";
        string chainTitle = BuildChainTitle(distinctTactics);
        string playbook = BuildPlaybook(distinctTactics);

        if (_chainsByScope.TryGetValue(scope, out var existing) && (alert.DetectedUtc - existing.LastSeenUtc).TotalMinutes <= 15)
        {
            existing.LastSeenUtc = alert.DetectedUtc;
            _chainsByScope[scope] = existing with
            {
                Severity = sev,
                Title = chainTitle,
                Tactics = distinctTactics,
                RuleIds = distinctRules,
                RiskScore = rawScore,
                Narrative = $"Correlated {list.Count} alert(s) across {distinctTactics.Count} MITRE tactic(s) in 15m: {string.Join(" → ", distinctTactics)}.",
                Playbook = playbook
            };
        }
        else
        {
            if (_chainsByScope.Count >= 100)
            {
                var oldest = _chainsByScope.OrderBy(kv => kv.Value.LastSeenUtc).First().Key;
                _chainsByScope.Remove(oldest);
            }
            _chainsByScope[scope] = new AttackChainIncident
            {
                Id = $"inc_{Guid.NewGuid():N}"[..14],
                StartedUtc = list.Min(a => a.DetectedUtc),
                LastSeenUtc = alert.DetectedUtc,
                Severity = sev,
                Scope = scope,
                Title = chainTitle,
                Tactics = distinctTactics,
                RuleIds = distinctRules,
                RiskScore = rawScore,
                Narrative = $"Correlated {list.Count} alert(s) across {distinctTactics.Count} MITRE tactic(s) in 15m: {string.Join(" → ", distinctTactics)}.",
                Playbook = playbook
            };
        }
    }

    private static string BuildChainTitle(List<string> tactics)
    {
        bool has(string t) => tactics.Any(x => x.Contains(t, StringComparison.OrdinalIgnoreCase));
        if (has("Impact") && (has("Defense Evasion") || has("Execution"))) return "Probable Ransomware Kill-Chain Sequence";
        if (has("Credential Access") && has("Initial Access")) return "Account Compromise & Credential Access Chain";
        if (has("Defense Evasion") && has("Credential Access")) return "Stealthy Credential Harvesting Incident";
        if (has("Execution") && has("Persistence")) return "Execution With Persistence Establishment";
        if (has("Privilege Escalation") && has("Defense Evasion")) return "Elevated Defense-Evasion Intrusion Pattern";
        return $"Multi-Stage Attack Chain ({tactics.Count} MITRE Tactics)";
    }

    private static string BuildPlaybook(List<string> tactics)
    {
        bool has(string t) => tactics.Any(x => x.Contains(t, StringComparison.OrdinalIgnoreCase));
        if (has("Impact"))
            return "1. Disconnect host from network immediately. 2. Preserve volatile memory & Security/Sysmon EVTX via Retention & Exports. 3. Verify immutable backups before recovery.";
        if (has("Credential Access"))
            return "1. Reset affected account credentials & revoke Kerberos/refresh tokens. 2. Inspect LSASS/4625/4624 timeline in Live Events. 3. Audit privileged group memberships.";
        if (has("Persistence"))
            return "1. Inspect newly created services (7045), scheduled tasks (4698), and WMI subscriptions (5861). 2. Verify binary signatures & quarantine unauthorized artifacts.";
        return "1. Open Threat Detection & filter correlated Rule IDs. 2. Export SHA-256 forensic bundle inside WLMM. 3. Review Audit & Posture for blind spots.";
    }

    public (int RiskScore, string RiskLevel) GetCachedBadgeMetrics()
        => (Volatile.Read(ref _cachedRiskScore), _cachedRiskLevel);

    public IntelligenceSnapshot BuildSnapshot(WlmState state, PostureSnapshot? latestPosture)
    {
        var nowTick = Environment.TickCount64;
        var prev = _cachedSnap;
        if (prev is not null && latestPosture is null && (nowTick - Interlocked.Read(ref _cachedSnapTick)) < 1200)
            return prev;

        var openAlerts = state.GetAlerts(take: 500).Where(a => a.TriageStatus is "Open" or "Investigating").ToList();

        lock (_stateLock)
        {
            var chains = _chainsByScope.Values.OrderByDescending(c => c.RiskScore).ThenByDescending(c => c.LastSeenUtc).Take(30).ToList();
            var anomalies = _anomalies.Take(80).ToList();
            var decoded = _decodedPayloads.Take(60).ToList();
            var clusters = _clusters.Values
                .OrderByDescending(c => c.TotalCount)
                .Take(40)
                .Select(c => new LogClusterItem
                {
                    Template = c.Template,
                    Severity = c.Severity,
                    TopSource = c.TopSource,
                    Count = c.TotalCount,
                    RecentCount = c.CurrWindowCount,
                    Trend = c.CurrWindowCount > c.PrevWindowCount + 2 ? "↑ Rising"
                          : (c.PrevWindowCount > c.CurrWindowCount + 2 ? "↓ Cooling" : "→ Steady"),
                    FirstSeenUtc = c.FirstSeenUtc,
                    LastSeenUtc = c.LastSeenUtc
                })
                .ToList();

            int totalErrWarn = _clusters.Values.Sum(c => c.TotalCount);
            double snr = totalErrWarn > 0 ? Math.Round((double)_clusters.Count / totalErrWarn * 100.0, 1) : 100.0;
            int matureSources = _sourceStats.Values.Count(s => s.WindowsCompleted >= 8);

            // Explainable composite 0..100 risk score
            double risk = 0;
            risk += openAlerts.Count(a => a.Severity == "Critical") * 22;
            risk += openAlerts.Count(a => a.Severity == "High") * 11;
            risk += openAlerts.Count(a => a.Severity == "Medium") * 4;
            risk += chains.Count > 0 ? Math.Min(35, chains.Max(c => c.RiskScore) * 0.35) : 0;
            risk += decoded.Count(d => d.RiskLevel is "Critical" or "High") * 12;
            risk += anomalies.Count(a => a.Kind == "CompromisePattern") * 20;
            risk += Math.Min(18, anomalies.Count(a => a.Severity is "High" or "Critical") * 6);
            if (latestPosture is not null && latestPosture.ComplianceScore < 70)
                risk += (70 - latestPosture.ComplianceScore) * 0.22; // Telemetry blind-spot penalty

            int riskScore = (int)Math.Clamp(Math.Round(risk), 0, 100);
            string riskLevel = riskScore >= 75 ? "CRITICAL" : riskScore >= 50 ? "HIGH" : riskScore >= 25 ? "ELEVATED" : "LOW";

            var recs = BuildRecommendations(openAlerts, chains, decoded, anomalies, clusters, latestPosture, state);

            var snap = new IntelligenceSnapshot
            {
                ComputedUtc = DateTimeOffset.UtcNow,
                RiskScore = riskScore,
                RiskLevel = riskLevel,
                TotalEventsAnalyzed = Volatile.Read(ref _eventsObserved),
                UniqueTemplates = _clusters.Count,
                SignalToNoiseRatio = snr,
                BaselineSourcesLearned = _sourceStats.Count,
                BaselineMatureSources = matureSources,
                AttackChainsCount = chains.Count,
                AnomaliesCount = anomalies.Count,
                DecodedPayloadsCount = decoded.Count,
                AttackChains = chains,
                Anomalies = anomalies,
                DecodedPayloads = decoded,
                NoiseClusters = clusters,
                Recommendations = recs
            };
            _cachedSnap = snap;
            Interlocked.Exchange(ref _cachedSnapTick, Environment.TickCount64);
            Volatile.Write(ref _cachedRiskScore, riskScore);
            _cachedRiskLevel = riskLevel;
            return snap;
        }
    }

    private static List<SmartRecommendation> BuildRecommendations(
        List<ThreatAlert> openAlerts,
        List<AttackChainIncident> chains,
        List<DecodedPayloadRecord> decoded,
        List<IntelligenceAnomaly> anomalies,
        List<LogClusterItem> clusters,
        PostureSnapshot? posture,
        WlmState state)
    {
        var recs = new List<SmartRecommendation>();

        if (chains.Any(c => c.RiskScore >= 55))
        {
            var top = chains[0];
            recs.Add(new SmartRecommendation
            {
                Priority = "P1",
                Title = $"Investigate Active Multi-Stage Incident: {top.Title}",
                Reason = $"{top.Scope} triggered {top.Tactics.Count} MITRE tactics ({string.Join(" → ", top.Tactics)}) with risk {top.RiskScore}/100.",
                ActionRoute = "threats",
                ActionLabel = "Open Threat Detection"
            });
        }
        if (decoded.Any(d => d.RiskLevel is "Critical" or "High"))
        {
            var d = decoded.First(x => x.RiskLevel is "Critical" or "High");
            recs.Add(new SmartRecommendation
            {
                Priority = "P1",
                Title = $"Inspect {decoded.Count(x => x.RiskLevel is "Critical" or "High")} Decoded / Obfuscated Payload(s)",
                Reason = $"Highest risk on {d.SourceName}: {d.Flags} (Shannon entropy {d.ShannonEntropy:0.00} bits/char).",
                ActionRoute = "intelligence",
                ActionLabel = "Review Decoded Text"
            });
        }
        if (openAlerts.Count > 0)
        {
            recs.Add(new SmartRecommendation
            {
                Priority = openAlerts.Any(a => a.Severity == "Critical") ? "P1" : "P2",
                Title = $"Triage {openAlerts.Count} Open Threat Alert(s)",
                Reason = $"{openAlerts.Count(a => a.Severity == "Critical")} Critical, {openAlerts.Count(a => a.Severity == "High")} High alerts awaiting investigation.",
                ActionRoute = "threats",
                ActionLabel = "Triage Alerts"
            });
        }
        if (!state.EnterpriseLoggingActive || (posture is not null && posture.ComplianceScore < 80))
        {
            recs.Add(new SmartRecommendation
            {
                Priority = "P2",
                Title = "Close Telemetry Blind Spots (Enterprise Engine v3.0)",
                Reason = posture is not null
                    ? $"Current posture compliance is {posture.ComplianceScore}% ({posture.DisabledCount} disabled gap(s)). Enable CmdLine 4688, PowerShell ScriptBlock & Sysmon for full kill-chain visibility."
                    : "Maximum Enterprise Telemetry Engine is currently inactive; enable it in Configure to unlock full DFIR visibility.",
                ActionRoute = "configure",
                ActionLabel = "Open Configure"
            });
        }
        var noisy = clusters.FirstOrDefault(c => c.Count >= 25);
        if (noisy is not null)
        {
            recs.Add(new SmartRecommendation
            {
                Priority = "P3",
                Title = $"Investigate High-Volume Error Cluster (×{noisy.Count})",
                Reason = $"Repeated {noisy.Severity} on {noisy.TopSource} ({noisy.Trend}): {Shorten(noisy.Template, 100)}",
                ActionRoute = "events",
                ActionLabel = "Filter Live Events"
            });
        }
        if (anomalies.Any(a => a.Kind == "StatisticalBurst"))
        {
            var b = anomalies.First(a => a.Kind == "StatisticalBurst");
            recs.Add(new SmartRecommendation
            {
                Priority = "P3",
                Title = $"Review Statistical Spike on {b.SourceName}",
                Reason = b.Evidence,
                ActionRoute = "analytics",
                ActionLabel = "View Analytics"
            });
        }
        if (recs.Count == 0)
        {
            recs.Add(new SmartRecommendation
            {
                Priority = "OK",
                Title = "Healthy Telemetry Baseline — No Active Incidents",
                Reason = "Intelligence Engine is actively learning baselines, clustering noise, decoding PowerShell payloads, and correlating MITRE tactics with minimal CPU.",
                ActionRoute = "dashboard",
                ActionLabel = "View Live Dashboard"
            });
        }
        return recs;
    }

    // ─── SHARED STATIC INTELLIGENCE PRIMITIVES (used by ThreatDetectionEngine & self-test) ────

    public static DecodedPayloadRecord? AnalyzePayload(UnifiedLogEvent ev)
    {
        var text = string.IsNullOrWhiteSpace(ev.CommandLine) ? ev.Message : $"{ev.CommandLine}\n{ev.Message}";
        if (string.IsNullOrWhiteSpace(text) || text.Length < 28) return null;

        // 1. Safe Base64 PowerShell UTF-16LE decoding (zero execution!)
        var psMatch = PsBase64ArgRegex().Match(text);
        if (psMatch.Success)
        {
            var b64 = psMatch.Groups[1].Value;
            if (TryDecodeBase64(b64, utf16Preferred: true, out var decoded, out var encLabel))
            {
                var flags = DetectObfuscationFlags(decoded) is { Length: > 0 } df ? $"PS-Base64 + {df}" : "PS-Base64";
                bool evil = MaliciousDecodedRegex().IsMatch(decoded);
                return new DecodedPayloadRecord
                {
                    Id = $"dec_{Guid.NewGuid():N}"[..14],
                    DetectedUtc = ev.TimestampUtc,
                    EventSeq = ev.Seq,
                    SourceName = ev.SourceName,
                    EncodingType = $"Decoded {encLabel}",
                    ShannonEntropy = Math.Round(ComputeShannonEntropy(b64), 2),
                    Flags = flags,
                    RiskLevel = evil ? "Critical" : "High",
                    OriginalSnippet = Shorten(b64, 240),
                    DecodedText = Shorten(decoded, 1800)
                };
            }
        }

        var dnMatch = DotNetBase64Regex().Match(text);
        if (dnMatch.Success)
        {
            var b64 = dnMatch.Groups[1].Value;
            if (TryDecodeBase64(b64, utf16Preferred: false, out var decoded, out var encLabel))
            {
                bool evil = MaliciousDecodedRegex().IsMatch(decoded);
                return new DecodedPayloadRecord
                {
                    Id = $"dec_{Guid.NewGuid():N}"[..14],
                    DetectedUtc = ev.TimestampUtc,
                    EventSeq = ev.Seq,
                    SourceName = ev.SourceName,
                    EncodingType = $"Decoded {encLabel}",
                    ShannonEntropy = Math.Round(ComputeShannonEntropy(b64), 2),
                    Flags = "FromBase64String",
                    RiskLevel = evil ? "Critical" : "High",
                    OriginalSnippet = Shorten(b64, 240),
                    DecodedText = Shorten(decoded, 1800)
                };
            }
        }

        // 2. Obfuscation / Invoke-Obfuscation heuristic & Shannon entropy scan on scripts/commands
        if (ev.Category == "PowerShell" || ev.EventId is 4104 or 4688 or 1 || !string.IsNullOrWhiteSpace(ev.CommandLine))
        {
            var target = !string.IsNullOrWhiteSpace(ev.CommandLine) ? ev.CommandLine : ev.Message;
            if (target.Length >= 80)
            {
                var entropy = ComputeShannonEntropy(target);
                var obfFlags = DetectObfuscationFlags(target);
                if (obfFlags.Length > 0 || (entropy >= 5.15 && target.Length >= 140))
                {
                    bool evil = MaliciousDecodedRegex().IsMatch(target);
                    return new DecodedPayloadRecord
                    {
                        Id = $"dec_{Guid.NewGuid():N}"[..14],
                        DetectedUtc = ev.TimestampUtc,
                        EventSeq = ev.Seq,
                        SourceName = ev.SourceName,
                        EncodingType = "Obfuscation Heuristic",
                        ShannonEntropy = Math.Round(entropy, 2),
                        Flags = obfFlags.Length > 0 ? obfFlags : $"HighEntropy({entropy:0.00})",
                        RiskLevel = evil ? "Critical" : (obfFlags.Length > 0 ? "High" : "Medium"),
                        OriginalSnippet = Shorten(target, 240),
                        DecodedText = Shorten(target, 1800)
                    };
                }
            }
        }

        return null;
    }

    public static bool TryDecodeBase64(string b64, bool utf16Preferred, out string decoded, out string encodingLabel)
    {
        decoded = "";
        encodingLabel = "";
        try
        {
            var clean = b64.Trim().TrimEnd('\0');
            if (clean.Length > 16384) clean = clean[..16384];
            var pad = clean.Length % 4;
            if (pad != 0) clean += new string('=', 4 - pad);
            var bytes = Convert.FromBase64String(clean);
            if (bytes.Length < 4) return false;

            if (utf16Preferred && bytes.Length % 2 == 0)
            {
                var s16 = Encoding.Unicode.GetString(bytes);
                if (PrintableRatio(s16) >= 0.80)
                {
                    decoded = s16;
                    encodingLabel = "UTF-16LE Base64";
                    return true;
                }
            }

            var s8 = Encoding.UTF8.GetString(bytes);
            if (PrintableRatio(s8) >= 0.80)
            {
                decoded = s8;
                encodingLabel = "UTF-8 Base64";
                return true;
            }
            return false;
        }
        catch
        {
            return false;
        }
    }

    private static double PrintableRatio(string s)
    {
        if (s.Length == 0) return 0;
        int ok = 0;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if ((c >= 32 && c <= 126) || c is '\r' or '\n' or '\t') ok++;
        }
        return (double)ok / s.Length;
    }

    public static double ComputeShannonEntropy(string s)
    {
        if (string.IsNullOrEmpty(s)) return 0;
        Span<int> ascii = stackalloc int[128];
        Dictionary<char, int>? ext = null;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (c < 128) ascii[c]++;
            else
            {
                ext ??= new Dictionary<char, int>();
                ext[c] = ext.GetValueOrDefault(c) + 1;
            }
        }
        double len = s.Length;
        double h = 0;
        for (int i = 0; i < 128; i++)
        {
            if (ascii[i] == 0) continue;
            double p = ascii[i] / len;
            h -= p * Math.Log2(p);
        }
        if (ext is not null)
        {
            foreach (var v in ext.Values)
            {
                double p = v / len;
                h -= p * Math.Log2(p);
            }
        }
        return h;
    }

    public static string DetectObfuscationFlags(string s)
    {
        var flags = new List<string>(4);
        int backticks = 0, carets = 0, charCasts = 0;
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] == '`') backticks++;
            else if (s[i] == '^') carets++;
        }
        if (backticks >= 8) flags.Add($"BacktickObf({backticks})");
        if (carets >= 8) flags.Add($"CaretObf({carets})");
        if (s.Contains("[char]", StringComparison.OrdinalIgnoreCase))
        {
            int idx = 0;
            while ((idx = s.IndexOf("[char]", idx, StringComparison.OrdinalIgnoreCase)) >= 0)
            {
                charCasts++;
                idx += 6;
            }
            if (charCasts >= 4) flags.Add($"CharCast({charCasts})");
        }
        if (s.Contains(" -f ", StringComparison.OrdinalIgnoreCase) && s.Contains("{0}", StringComparison.Ordinal) && s.Contains("{1}", StringComparison.Ordinal))
            flags.Add("FormatStringObf");
        if (s.Contains("amsiutils", StringComparison.OrdinalIgnoreCase) || s.Contains("amsiinitfailed", StringComparison.OrdinalIgnoreCase))
            flags.Add("AMSI-Bypass");
        return string.Join(", ", flags);
    }

    public static string NormalizeTemplate(string message)
    {
        if (string.IsNullOrWhiteSpace(message)) return "";
        var s = message.Length > 260 ? message[..260] : message;
        s = s.Replace('\r', ' ').Replace('\n', ' ').Trim();
        s = GuidRegex().Replace(s, "<GUID>");
        s = HexRegex().Replace(s, "<HEX>");
        s = IpRegex().Replace(s, "<IP>");
        s = NumberRegex().Replace(s, "<N>");
        return s.Length > 180 ? s[..180] + "…" : s;
    }

    private static string Shorten(string s, int max)
        => string.IsNullOrEmpty(s) ? "" : (s.Length <= max ? s : s[..max] + "…");
}
