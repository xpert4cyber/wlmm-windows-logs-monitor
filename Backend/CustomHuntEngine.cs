using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Text.Json;

namespace Wlm.Backend;

public sealed record SigmaLiteRule
{
    public required string Id { get; init; }
    public required string Title { get; init; }
    public required string Level { get; init; } // "critical" | "high" | "medium" | "low"
    public string MitreTag { get; init; } = "";
    public List<string> Keywords { get; init; } = [];
    public List<int> EventIds { get; init; } = [];
    public bool MatchAll { get; init; }
}

public sealed record HuntMatchResult
{
    public required DateTimeOffset TimestampUtc { get; init; }
    public required string Source { get; init; }
    public int? EventId { get; init; }
    public required string Severity { get; init; }
    public required string RuleTitle { get; init; }
    public required string MatchedOn { get; init; }
    public required string Snippet { get; init; }
}

public sealed record ComplianceFrameworkRow
{
    public required string Framework { get; init; }
    public required string Version { get; init; }
    public int TotalControls { get; init; }
    public int PassedControls { get; init; }
    public int Gaps { get; init; }
    public int ScorePercent { get; init; }
    public required string MappedControls { get; init; }
    public required string Status { get; init; }
}

/// <summary>
/// Hayabusa-inspired Offline .evtx Threat Hunter, safe dependency-free Sigma-YAML rule parser,
/// persistent local IoC Watchlist, and real Compliance Framework mapper (CIS, NIST 800-53,
/// PCI-DSS v4.0, HIPAA, ISO 27001:2022, SOC 2).
/// </summary>
public sealed class CustomHuntEngine
{
    private readonly string _iocFile;
    private readonly string _fimFile;
    private readonly object _lock = new();

    public List<string> IocEntries { get; private set; } = [];
    public List<SigmaLiteRule> SigmaRules { get; private set; } = [];
    public List<FimBaselineEntry> FimBaseline { get; private set; } = [];

    public CustomHuntEngine(string dataRoot)
    {
        _iocFile = Path.Combine(dataRoot, "ioc-watchlist.json");
        _fimFile = Path.Combine(dataRoot, "fim-baseline.json");
        LoadState();
    }

    private void LoadState()
    {
        try
        {
            if (File.Exists(_iocFile))
                IocEntries = JsonSerializer.Deserialize<List<string>>(File.ReadAllText(_iocFile)) ?? [];
        }
        catch { }

        try
        {
            if (File.Exists(_fimFile))
                FimBaseline = JsonSerializer.Deserialize<List<FimBaselineEntry>>(File.ReadAllText(_fimFile)) ?? [];
        }
        catch { }
    }

    public void SaveIocs(IEnumerable<string> entries)
    {
        lock (_lock)
        {
            IocEntries = entries
                .Where(e => !string.IsNullOrWhiteSpace(e))
                .Select(e => e.Trim())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            try { File.WriteAllText(_iocFile, JsonSerializer.Serialize(IocEntries, new JsonSerializerOptions { WriteIndented = true })); } catch { }
        }
    }

    public void SaveFimBaseline(List<FimBaselineEntry> baseline)
    {
        lock (_lock)
        {
            FimBaseline = baseline;
            try { File.WriteAllText(_fimFile, JsonSerializer.Serialize(FimBaseline, new JsonSerializerOptions { WriteIndented = true })); } catch { }
        }
    }

    /// <summary>
    /// Safely parses Sigma-style YAML rules (zero external parser, zero deserialization gadgets).
    /// Supports: title, id, level, tags (attack.tXXXX), EventID lists, keywords lists, condition ('all' vs any).
    /// </summary>
    public static SigmaLiteRule? ParseSigmaYaml(string yaml)
    {
        if (string.IsNullOrWhiteSpace(yaml)) return null;
        string id = $"sig_{Guid.NewGuid():N}"[..12];
        string title = "Custom Sigma Rule";
        string level = "high";
        string mitre = "";
        bool matchAll = false;
        var keywords = new List<string>();
        var eventIds = new List<int>();
        string section = "";

        foreach (var raw in yaml.Split(['\r', '\n']))
        {
            var trimmed = raw.Trim();
            if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith('#')) continue;

            if (trimmed.StartsWith("title:", StringComparison.OrdinalIgnoreCase))
            { title = Unquote(trimmed[6..]); section = ""; continue; }
            if (trimmed.StartsWith("id:", StringComparison.OrdinalIgnoreCase))
            { id = Unquote(trimmed[3..]); section = ""; continue; }
            if (trimmed.StartsWith("level:", StringComparison.OrdinalIgnoreCase))
            { level = Unquote(trimmed[6..]).ToLowerInvariant(); section = ""; continue; }
            if (trimmed.StartsWith("condition:", StringComparison.OrdinalIgnoreCase))
            { matchAll = trimmed[10..].Contains("all", StringComparison.OrdinalIgnoreCase); section = ""; continue; }
            if (trimmed.StartsWith("tags:", StringComparison.OrdinalIgnoreCase)) { section = "tags"; continue; }
            if (trimmed.StartsWith("EventID:", StringComparison.OrdinalIgnoreCase))
            {
                section = "eventid";
                var rest = Unquote(trimmed[8..]);
                if (int.TryParse(rest, out var singleId)) eventIds.Add(singleId);
                continue;
            }
            if (trimmed.StartsWith("keywords:", StringComparison.OrdinalIgnoreCase) ||
                trimmed.Contains("|contains", StringComparison.OrdinalIgnoreCase))
            {
                section = "keywords";
                var idx = trimmed.IndexOf(':');
                if (idx >= 0 && idx + 1 < trimmed.Length)
                {
                    var inline = Unquote(trimmed[(idx + 1)..]);
                    if (!string.IsNullOrEmpty(inline)) keywords.Add(inline);
                }
                continue;
            }

            if (trimmed.StartsWith("- "))
            {
                var val = Unquote(trimmed[2..]);
                if (section == "tags" && val.StartsWith("attack.t", StringComparison.OrdinalIgnoreCase))
                    mitre = val[7..].ToUpperInvariant();
                else if (section == "eventid" && int.TryParse(val, out var eid))
                    eventIds.Add(eid);
                else if (section == "keywords" && !string.IsNullOrWhiteSpace(val))
                    keywords.Add(val);
            }
        }

        if (keywords.Count == 0 && eventIds.Count == 0) return null;
        return new SigmaLiteRule { Id = id, Title = title, Level = level, MitreTag = mitre, Keywords = keywords, EventIds = eventIds, MatchAll = matchAll };
    }

    public int ImportSigmaRules(IEnumerable<string> yamlDocuments)
    {
        int added = 0;
        lock (_lock)
        {
            foreach (var doc in yamlDocuments)
            {
                var r = ParseSigmaYaml(doc);
                if (r is null) continue;
                SigmaRules.RemoveAll(x => x.Id.Equals(r.Id, StringComparison.OrdinalIgnoreCase));
                SigmaRules.Add(r);
                added++;
            }
        }
        return added;
    }

    public ThreatAlert? EvaluateLiveIoc(UnifiedLogEvent ev)
    {
        List<string> iocs;
        List<SigmaLiteRule> rules;
        lock (_lock)
        {
            if (IocEntries.Count == 0 && SigmaRules.Count == 0) return null;
            iocs = IocEntries.Count > 0 ? IocEntries.ToList() : [];
            rules = SigmaRules.Count > 0 ? SigmaRules.ToList() : [];
        }

        var text = $"{ev.Message}\n{ev.CommandLine}\n{ev.IpAddress}\n{ev.ProcessName}\n{ev.User}";
        foreach (var ioc in iocs)
        {
            if (text.Contains(ioc, StringComparison.OrdinalIgnoreCase))
            {
                return new ThreatAlert
                {
                    Id = $"alt_{Guid.NewGuid():N}"[..16],
                    RuleId = "IOC-WATCH",
                    Title = $"IoC Watchlist Match: {ioc}",
                    Description = "Incoming live log event matched a local IoC Watchlist indicator.",
                    Severity = "Critical",
                    MitreTactic = "Initial Access",
                    MitreTechnique = "IoC",
                    DetectedUtc = ev.TimestampUtc,
                    LastSeenUtc = ev.TimestampUtc,
                    TriggerEventSeq = ev.Seq,
                    SourceName = ev.SourceName,
                    EventId = ev.EventId,
                    Evidence = text.Length > 400 ? text[..400] + "…" : text,
                    Recommendation = "Isolate or investigate the matching host/IP/user immediately."
                };
            }
        }

        foreach (var r in rules)
        {
            bool eidHit = r.EventIds.Count > 0 && ev.EventId.HasValue && r.EventIds.Contains(ev.EventId.Value);
            bool kwHit = r.Keywords.Count > 0 && (r.MatchAll
                ? r.Keywords.All(k => text.Contains(k, StringComparison.OrdinalIgnoreCase))
                : r.Keywords.Any(k => text.Contains(k, StringComparison.OrdinalIgnoreCase)));
            bool matched = r.MatchAll && r.EventIds.Count > 0 && r.Keywords.Count > 0 ? (eidHit && kwHit) : (eidHit || kwHit);
            if (matched)
            {
                return new ThreatAlert
                {
                    Id = $"alt_{Guid.NewGuid():N}"[..16],
                    RuleId = r.Id,
                    Title = $"[Sigma] {r.Title}",
                    Description = "Matched custom imported Sigma-YAML rule in real time.",
                    Severity = char.ToUpperInvariant(r.Level[0]) + r.Level[1..],
                    MitreTactic = "Custom Hunt",
                    MitreTechnique = string.IsNullOrEmpty(r.MitreTag) ? "Sigma" : r.MitreTag,
                    DetectedUtc = ev.TimestampUtc,
                    LastSeenUtc = ev.TimestampUtc,
                    TriggerEventSeq = ev.Seq,
                    SourceName = ev.SourceName,
                    EventId = ev.EventId,
                    Evidence = text.Length > 400 ? text[..400] + "…" : text,
                    Recommendation = "Review matched custom Sigma rule context inside DFIR & Hunt."
                };
            }
        }
        return null;
    }

    public List<HuntMatchResult> HuntEvents(IEnumerable<UnifiedLogEvent> events, IReadOnlyList<SigmaLiteRule>? extraRules = null)
    {
        List<string> iocs;
        List<SigmaLiteRule> rules;
        lock (_lock)
        {
            iocs = IocEntries.ToList();
            rules = extraRules is not null ? SigmaRules.Concat(extraRules).ToList() : SigmaRules.ToList();
        }

        var hits = new List<HuntMatchResult>();
        var builtinThreats = new ThreatDetectionEngine();

        foreach (var ev in events)
        {
            var text = $"{ev.Message}\n{ev.CommandLine}\n{ev.IpAddress}\n{ev.ProcessName}\n{ev.User}";

            // Built-in 125 MITRE ATT&CK rules
            var al = builtinThreats.Evaluate(ev);
            if (al is not null)
            {
                hits.Add(new HuntMatchResult
                {
                    TimestampUtc = ev.TimestampUtc,
                    Source = ev.SourceName,
                    EventId = ev.EventId,
                    Severity = al.Severity,
                    RuleTitle = $"{al.RuleId}: {al.Title}",
                    MatchedOn = al.MitreTechnique,
                    Snippet = al.Evidence
                });
            }

            // Custom IoC watchlist
            foreach (var ioc in iocs)
            {
                if (text.Contains(ioc, StringComparison.OrdinalIgnoreCase))
                {
                    hits.Add(new HuntMatchResult
                    {
                        TimestampUtc = ev.TimestampUtc,
                        Source = ev.SourceName,
                        EventId = ev.EventId,
                        Severity = "Critical",
                        RuleTitle = "Custom IoC Watchlist Hit",
                        MatchedOn = ioc,
                        Snippet = text.Length > 260 ? text[..260] + "…" : text
                    });
                    break;
                }
            }

            // Imported Sigma-YAML rules
            foreach (var r in rules)
            {
                bool eidHit = r.EventIds.Count > 0 && ev.EventId.HasValue && r.EventIds.Contains(ev.EventId.Value);
                bool kwHit = false;
                string matchedKw = "";
                if (r.Keywords.Count > 0)
                {
                    if (r.MatchAll)
                    {
                        kwHit = r.Keywords.All(k => text.Contains(k, StringComparison.OrdinalIgnoreCase));
                        if (kwHit) matchedKw = string.Join(" & ", r.Keywords);
                    }
                    else
                    {
                        var found = r.Keywords.FirstOrDefault(k => text.Contains(k, StringComparison.OrdinalIgnoreCase));
                        if (found is not null) { kwHit = true; matchedKw = found; }
                    }
                }
                bool matched = r.MatchAll && r.EventIds.Count > 0 && r.Keywords.Count > 0
                    ? (eidHit && kwHit)
                    : (eidHit || kwHit);

                if (matched)
                {
                    hits.Add(new HuntMatchResult
                    {
                        TimestampUtc = ev.TimestampUtc,
                        Source = ev.SourceName,
                        EventId = ev.EventId,
                        Severity = char.ToUpperInvariant(r.Level[0]) + r.Level[1..],
                        RuleTitle = $"[Sigma] {r.Title}",
                        MatchedOn = !string.IsNullOrEmpty(matchedKw) ? matchedKw : $"ID {ev.EventId}",
                        Snippet = text.Length > 260 ? text[..260] + "…" : text
                    });
                }
            }
        }
        return hits.OrderByDescending(h => h.TimestampUtc).ToList();
    }

    /// <summary>
    /// Hayabusa-style offline .evtx forensic file threat hunter using native Windows EventLogReader.
    /// </summary>
    public (int Scanned, List<HuntMatchResult> Matches, string Error) HuntEvtxFile(string evtxPath, int maxRecords = 25000)
    {
        if (!File.Exists(evtxPath)) return (0, [], "File does not exist.");
        var events = new List<UnifiedLogEvent>();
        int scanned = 0;
        try
        {
            var query = new EventLogQuery(evtxPath, PathType.FilePath, "*");
            using var reader = new EventLogReader(query);
            while (scanned < maxRecords)
            {
                using var rec = reader.ReadEvent();
                if (rec is null) break;
                scanned++;
                string msg = "";
                try { msg = rec.FormatDescription() ?? ""; } catch { }
                string xml = "";
                try { xml = rec.ToXml(); } catch { }
                if (string.IsNullOrWhiteSpace(msg)) msg = xml.Length > 400 ? xml[..400] : xml;

                events.Add(new UnifiedLogEvent
                {
                    Seq = scanned,
                    TimestampUtc = rec.TimeCreated.HasValue ? new DateTimeOffset(rec.TimeCreated.Value.ToUniversalTime(), TimeSpan.Zero) : DateTimeOffset.UtcNow,
                    SourceId = "offline_evtx",
                    SourceName = Path.GetFileName(evtxPath),
                    SourceKind = "EventChannel",
                    Category = "Offline EVTX",
                    ChannelOrPath = evtxPath,
                    Severity = rec.Level switch { 1 => "Critical", 2 => "Error", 3 => "Warning", 5 => "Verbose", _ => "Information" },
                    EventId = rec.Id,
                    Provider = rec.ProviderName ?? "Windows",
                    Computer = rec.MachineName ?? "",
                    Message = msg.Length > 1500 ? msg[..1500] : msg,
                    RawData = xml.Length > 3000 ? xml[..3000] : xml,
                    Format = "EVTX"
                });
            }
            return (scanned, HuntEvents(events), "");
        }
        catch (Exception ex)
        {
            return (scanned, [], ex.Message);
        }
    }

    /// <summary>
    /// Maps live PostureSnapshot checks honestly to 6 major global compliance frameworks.
    /// </summary>
    public static List<ComplianceFrameworkRow> BuildComplianceMatrix(PostureSnapshot posture)
    {
        bool Ok(string idSubstring)
        {
            var matches = posture.Checks.Where(c =>
                c.Id.Contains(idSubstring, StringComparison.OrdinalIgnoreCase) ||
                c.Name.Contains(idSubstring, StringComparison.OrdinalIgnoreCase) ||
                c.Section.Contains(idSubstring, StringComparison.OrdinalIgnoreCase)).ToList();
            return matches.Count > 0 && matches.All(m => m.Status.Equals("Enabled", StringComparison.OrdinalIgnoreCase));
        }

        ComplianceFrameworkRow Row(string fw, string ver, (string Control, bool Pass)[] items)
        {
            int pass = items.Count(i => i.Pass);
            int pct = items.Length > 0 ? (int)Math.Round(pass * 100.0 / items.Length) : 0;
            return new ComplianceFrameworkRow
            {
                Framework = fw, Version = ver,
                TotalControls = items.Length, PassedControls = pass, Gaps = items.Length - pass,
                ScorePercent = pct,
                MappedControls = string.Join(", ", items.Select(i => $"{i.Control}:{(i.Pass ? "✓" : "✗")}")),
                Status = pct >= 85 ? "Compliant" : pct >= 55 ? "Partial" : "Gap"
            };
        }

        var uac = Ok("UAC");
        var ps = Ok("PowerShell") || Ok("ScriptBlock");
        var cmd = Ok("Command") || Ok("4688");
        var sysmon = Ok("Sysmon");
        var audit = Ok("Audit");
        var fw = Ok("Firewall");
        var def = Ok("Defender");
        var smb = Ok("SMB");

        return
        [
            Row("CIS Windows Benchmark", "v3.0 L1/L2", [("17.x AuditPol", audit), ("18.x CmdLine 4688", cmd), ("18.x PS Logging", ps), ("9.x Firewall Log", fw), ("Sysmon", sysmon), ("Defender", def)]),
            Row("NIST SP 800-53", "Rev 5 (AU/SI)", [("AU-2 Event Logs", audit), ("AU-3 CmdLine", cmd), ("AU-12 PS Forensics", ps), ("SI-3 Defender", def), ("SI-4 Sysmon", sysmon), ("SC-7 Firewall", fw)]),
            Row("PCI-DSS", "v4.0 Req 10", [("10.2.1 Audit Trails", audit), ("10.2.2 Admin Actions", uac), ("10.3 Integrity/Sysmon", sysmon), ("10.4 Process CmdLine", cmd), ("1.x Firewall Log", fw), ("5.x Malware Prot", def)]),
            Row("HIPAA Security Rule", "§164.312(b)", [("Audit Controls", audit), ("Malware Defense", def), ("Access/SMB Audit", smb), ("Script Visibility", ps), ("Endpoint Elevation", uac)]),
            Row("ISO/IEC 27001", "2022 Annex A.8", [("A.8.15 Logging", audit), ("A.8.16 Monitoring", sysmon), ("A.8.7 Malware", def), ("A.8.20 Network/FW", fw), ("A.8.23 PS/Exec", ps)]),
            Row("SOC 2 Trust Criteria", "CC6 / CC7", [("CC7.1 Detection", sysmon), ("CC7.2 Anomaly/Logs", audit), ("CC7.2 CmdLine", cmd), ("CC6.6 Firewall", fw), ("CC6.8 Malware", def)])
        ];
    }

    private static string Unquote(string s)
    {
        s = s.Trim();
        if (s.Length >= 2 && ((s[0] == '\'' && s[^1] == '\'') || (s[0] == '"' && s[^1] == '"')))
            return s[1..^1];
        return s;
    }
}
