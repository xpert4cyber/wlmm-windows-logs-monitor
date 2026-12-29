using System.Buffers;
using System.Collections.Concurrent;
using System.IO;
using System.IO.Compression;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Wlm.Backend;

public sealed record LolbasEntry(
    string Name,
    string Description,
    string MitreId,
    string Category,
    string SampleCommand,
    string SourcePath);

public sealed record LolDriverEntry(
    string Name,
    string Category,
    string MitreId,
    string Sha256,
    string Sha1,
    string Md5,
    string FileName,
    string Description,
    string SourcePath);

public sealed record ExternalRuleEntry(
    string Repo,
    string Title,
    string Severity,
    string MitreId,
    int[] EventIds,
    string[] Keywords,
    string RelativePath);

public sealed record AtomicRefEntry(
    string TechniqueId,
    int TestCount,
    string SampleNames,
    string RelativePath);

public sealed record CorpusFolderStatus(
    string Name,
    string Category,
    string Status,
    string RecordsOrSize,
    string Role,
    string Path);

public sealed record LolRmmEntry(
    string Name,
    string Category,
    string[] ProcessNames,
    string Website,
    string Description);

public sealed record HijackLibEntry(
    string DllName,
    string Vendor,
    string VulnerableExes,
    string ExpectedLocations);

public sealed record CisaKevEntry(
    string CveId,
    string VendorProject,
    string Product,
    string VulnerabilityName,
    bool KnownRansomware,
    string DateAdded,
    string DueDate);

public sealed record HuntKeywordEntry(
    string Keyword,
    string Tool,
    string MitreId,
    string Category,
    int SeverityScore);

public sealed record EventIdRefInfo(int EventId, string Title, string Description, string MitreHint);

/// <summary>
/// Compiles and caches compact offline indexes over WLMM's extended Tracking DB repositories:
///   • Rule packs: SigmaHQ, Hayabusa, Elastic Detection Rules, Splunk Security Content, Azure Sentinel
///   • Abuse catalogs: LOLBAS, LOLDrivers (exact BYOVD hashes), Atomic Red Team
///   • Threat IOCs: signature-base hash/domain IOCs, Maltrail malware/suspicious domains &amp; IPs
///   • Reference &amp; Forensics: EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack, OSSEM-DD, DeepBlueCLI,
///     WELA, EnableWindowsLogSettings, Windows-auditing-baseline, Event-Forwarding-Guidance,
///     windows-event-forwarding, EVTX-ETW-Resources, evtx-baseline, Security-Datasets,
///     ToolAnalysisResultSheet, protections-artifacts, sysmon-modular, awesome-lists.
/// Zero idle CPU, zero raw 50,000-file rescans on startup (compact versioned JSON cache).
/// </summary>
public sealed partial class ThreatIntelCorpusService
{
    private const int MaxIndexedRulesPerRepo = int.MaxValue;
    private const string CacheFileName = "intel-corpus-v2.json";

    private readonly string _cacheDir;
    private readonly string _cachePath;
    private readonly object _lock = new();
    private bool _loaded;

    private readonly Dictionary<string, LolbasEntry> _lolbas = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, LolDriverEntry> _driversByHash = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, LolDriverEntry> _driversByName = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, LolRmmEntry> _lolRmmByProc = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, HijackLibEntry> _hijackLibs = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, CisaKevEntry> _cisaKev = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<HuntKeywordEntry> _huntKeywords = [];
    private Dictionary<string, HuntKeywordEntry> _huntKwByKey = new(StringComparer.OrdinalIgnoreCase);
    private SearchValues<string>? _huntKwSearch;
    private readonly Dictionary<string, AtomicRefEntry> _atomic = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _sigBaseHashes = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _badDomains = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _maltrailScannerIps = new(StringComparer.Ordinal);
    private readonly List<ExternalRuleEntry> _externalRules = [];
    private readonly List<CorpusFolderStatus> _repoStatuses = [];
    private readonly Dictionary<int, EventIdRefInfo> _eventIdRefs = BuildCoreEventIdRefs();
    private readonly ConcurrentDictionary<string, bool> _evtxSampleCache = new(StringComparer.OrdinalIgnoreCase);

    public string TrackingDbRoot { get; private set; } = "";
    public string EvtxSamplesDir { get; private set; } = "";
    public bool IsLoaded => Volatile.Read(ref _loaded);
    public int LolbasCount => _lolbas.Count;
    public int LolDriversCount => _driversByHash.Count;
    public int LolRmmCount => _lolRmmByProc.Count;
    public int HijackLibsCount => _hijackLibs.Count;
    public int CisaKevCount => _cisaKev.Count;
    public int HuntKeywordCount => _huntKeywords.Count;
    public int ExternalRuleCount => _externalRules.Count;
    public int AtomicTechniqueCount => _atomic.Count;
    public int SigBaseHashCount => _sigBaseHashes.Count;
    public int MaltrailAndSigDomainCount => _badDomains.Count;
    public int MaltrailScannerIpCount => _maltrailScannerIps.Count;
    public int EvtxSampleCount { get; private set; }
    public event Action? Loaded;

    private sealed class CorpusCacheDto
    {
        public string Root { get; set; } = "";
        public List<LolbasEntry> Lolbas { get; set; } = [];
        public List<LolDriverEntry> Drivers { get; set; } = [];
        public List<AtomicRefEntry> Atomic { get; set; } = [];
        public List<string> SigHashes { get; set; } = [];
        public List<string> BadDomains { get; set; } = [];
        public List<string> ScannerIps { get; set; } = [];
        public List<ExternalRuleEntry> Rules { get; set; } = [];
        public List<CorpusFolderStatus> Repos { get; set; } = [];
        public int EvtxSamples { get; set; }
        public string EvtxSamplesDir { get; set; } = "";
    }

    [GeneratedRegex(@"\b(T\d{4}(?:\.\d{3})?)\b", RegexOptions.IgnoreCase)]
    private static partial Regex MitreRegex();

    [GeneratedRegex(@"(?:EventID|event\.code|EventCode)\s*[:=]\s*\[?\s*(\d{1,5})", RegexOptions.IgnoreCase)]
    private static partial Regex EventIdRegex();

    [GeneratedRegex(@"\b(CVE-\d{4}-\d{4,7})\b", RegexOptions.IgnoreCase)]
    private static partial Regex CveRegex();

    [GeneratedRegex(@"\b[0-9a-fA-F]{64}\b")]
    private static partial Regex Sha256Regex();

    [GeneratedRegex(@"\b[0-9a-fA-F]{40}\b")]
    private static partial Regex Sha1Regex();

    [GeneratedRegex(@"\b[0-9a-fA-F]{32}\b")]
    private static partial Regex Md5Regex();

    public ThreatIntelCorpusService(string dataRoot)
    {
        _cacheDir = Path.Combine(dataRoot, "cache");
        Directory.CreateDirectory(_cacheDir);
        _cachePath = Path.Combine(_cacheDir, CacheFileName);
        TrackingDbRoot = TrackingDbService.ResolveTrackingDbRoot();
    }

    public void EnsureLoadedAsync()
    {
        if (IsLoaded) return;
        _ = Task.Run(() => LoadAll());
    }

    public void LoadAll(bool forceRebuild = false)
    {
        lock (_lock)
        {
            if (_loaded && !forceRebuild) return;
            var root = TrackingDbService.ResolveTrackingDbRoot();
            TrackingDbRoot = root;
            if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root))
            {
                _loaded = true;
                Loaded?.Invoke();
                return;
            }

            if (!forceRebuild && TryLoadCompiledCorpus(root))
            {
                _loaded = true;
                Loaded?.Invoke();
                return;
            }

            if (!forceRebuild && TryLoadFromCache(root))
            {
                _loaded = true;
                Loaded?.Invoke();
                return;
            }

            _lolbas.Clear();
            _driversByHash.Clear();
            _driversByName.Clear();
            _lolRmmByProc.Clear();
            _hijackLibs.Clear();
            _cisaKev.Clear();
            _huntKeywords.Clear();
            _atomic.Clear();
            _sigBaseHashes.Clear();
            _badDomains.Clear();
            _maltrailScannerIps.Clear();
            _externalRules.Clear();
            _repoStatuses.Clear();
            EvtxSampleCount = 0;
            EvtxSamplesDir = "";

            // 1. LOLBAS, LOLRMM, HijackLibs, CISA KEV, ThreatHunting-Keywords
            IndexLolbas(root);
            IndexLolRmm(root);
            IndexHijackLibs(root);
            IndexCisaKev(root);
            IndexThreatHuntingKeywords(root);
            RebuildHuntKeywordMatcher();

            // 2. LOLDrivers (BYOVD vulnerable driver hashes)
            IndexLolDrivers(root);

            // 3. Atomic Red Team (purple-team test mappings per MITRE ID)
            IndexAtomicRedTeam(root);

            // 4. signature-base & maltrail compact IOCs
            IndexSignatureBase(root);
            IndexMaltrailCompact(root);

            // 5. Rule Packs (SigmaHQ, Hayabusa, Elastic, Splunk, Azure Sentinel)
            IndexYamlRuleRepo(root, "sigma-", "SigmaHQ", ["rules\\windows", "rules-threat-hunting\\windows", "rules-emerging-threats"]);
            IndexYamlRuleRepo(root, "hayabusa-rules-", "Hayabusa", ["hayabusa", "sigma"]);
            IndexElasticTomlRepo(root);
            IndexSplunkYamlRepo(root);
            IndexSentinelYamlRepo(root);

            // 6. EVTX Attack Samples directory
            var evtxDir = FindRepoDir(root, "EVTX-ATTACK-SAMPLES-");
            if (evtxDir is not null)
            {
                EvtxSamplesDir = evtxDir;
                try { EvtxSampleCount = Directory.EnumerateFiles(evtxDir, "*.evtx", SearchOption.AllDirectories).Count(); } catch { }
            }

            // 7. Catalog ALL repository folders inside Tracking DB for Status UI
            CatalogAllFolders(root);

            SaveCache(root);
            _loaded = true;
        }
        Loaded?.Invoke();
    }

    private bool TryLoadFromCache(string root)
    {
        try
        {
            if (!File.Exists(_cachePath)) return false;
            var age = DateTime.UtcNow - File.GetLastWriteTimeUtc(_cachePath);
            if (age.TotalDays > 14) return false;
            var dto = JsonSerializer.Deserialize<CorpusCacheDto>(File.ReadAllText(_cachePath));
            if (dto is null || !string.Equals(dto.Root, root, StringComparison.OrdinalIgnoreCase)) return false;
            // Rebuild automatically if new repo folders were added after cache creation
            var currentDirCount = Directory.GetDirectories(root).Length;
            if (dto.Repos.Count == 0 || Math.Abs(currentDirCount - dto.Repos.Count) > 8) return false;
            if (dto.EvtxSamples == 0)
            {
                var evtxCheck = FindRepoDir(root, "EVTX-ATTACK-SAMPLES-");
                if (evtxCheck is not null && Directory.EnumerateFiles(evtxCheck, "*.evtx", SearchOption.AllDirectories).Any())
                    return false;
            }

            _lolbas.Clear();
            foreach (var e in dto.Lolbas) _lolbas[e.Name] = e;
            _driversByHash.Clear(); _driversByName.Clear();
            foreach (var d in dto.Drivers)
            {
                if (!string.IsNullOrEmpty(d.Sha256)) _driversByHash[d.Sha256] = d;
                if (!string.IsNullOrEmpty(d.Sha1)) _driversByHash[d.Sha1] = d;
                if (!string.IsNullOrEmpty(d.Md5)) _driversByHash[d.Md5] = d;
                if (!string.IsNullOrEmpty(d.FileName)) _driversByName.TryAdd(d.FileName, d);
            }
            _atomic.Clear();
            foreach (var a in dto.Atomic) _atomic[a.TechniqueId] = a;
            _sigBaseHashes.Clear();
            foreach (var h in dto.SigHashes) _sigBaseHashes.Add(h);
            _badDomains.Clear();
            foreach (var dm in dto.BadDomains) _badDomains.Add(dm);
            _maltrailScannerIps.Clear();
            foreach (var sip in dto.ScannerIps) _maltrailScannerIps.Add(sip);
            _externalRules.Clear();
            _externalRules.AddRange(dto.Rules);
            _repoStatuses.Clear();
            _repoStatuses.AddRange(dto.Repos);
            EvtxSampleCount = dto.EvtxSamples;
            EvtxSamplesDir = dto.EvtxSamplesDir;
            return true;
        }
        catch { return false; }
    }

    private void SaveCache(string root)
    {
        try
        {
            var uniqueDrivers = _driversByHash.Values.DistinctBy(d => d.Sha256 + "|" + d.FileName).ToList();
            var dto = new CorpusCacheDto
            {
                Root = root,
                Lolbas = _lolbas.Values.ToList(),
                Drivers = uniqueDrivers,
                Atomic = _atomic.Values.ToList(),
                SigHashes = _sigBaseHashes.ToList(),
                BadDomains = _badDomains.ToList(),
                ScannerIps = _maltrailScannerIps.ToList(),
                Rules = _externalRules,
                Repos = _repoStatuses,
                EvtxSamples = EvtxSampleCount,
                EvtxSamplesDir = EvtxSamplesDir
            };
            File.WriteAllText(_cachePath, JsonSerializer.Serialize(dto));
        }
        catch { }
    }

    // ─── Public Lookups ───────────────────────────────────────────────────────────────────────────

    public LolbasEntry? LookupLolbas(string? exeOrPath)
    {
        if (string.IsNullOrWhiteSpace(exeOrPath)) return null;
        var name = Path.GetFileName(exeOrPath.Trim());
        return _lolbas.TryGetValue(name, out var e) ? e : null;
    }

    public LolDriverEntry? LookupVulnerableDriver(string? hashOrText, string? driverFileName = null)
    {
        if (!string.IsNullOrWhiteSpace(hashOrText))
        {
            foreach (Match m in Sha256Regex().Matches(hashOrText))
                if (_driversByHash.TryGetValue(m.Value.ToLowerInvariant(), out var d)) return d;
            foreach (Match m in Sha1Regex().Matches(hashOrText))
                if (_driversByHash.TryGetValue(m.Value.ToLowerInvariant(), out var d)) return d;
            foreach (Match m in Md5Regex().Matches(hashOrText))
                if (_driversByHash.TryGetValue(m.Value.ToLowerInvariant(), out var d)) return d;
        }
        if (!string.IsNullOrWhiteSpace(driverFileName))
        {
            var fn = Path.GetFileName(driverFileName.Trim());
            if (_driversByName.TryGetValue(fn, out var d)) return d;
        }
        return null;
    }

    public bool IsKnownBadHash(string? text)
    {
        if (string.IsNullOrWhiteSpace(text) || _sigBaseHashes.Count == 0) return false;
        foreach (Match m in Sha256Regex().Matches(text))
            if (_sigBaseHashes.Contains(m.Value)) return true;
        foreach (Match m in Md5Regex().Matches(text))
            if (_sigBaseHashes.Contains(m.Value)) return true;
        return false;
    }

    public string? FindBadDomain(string? domain)
    {
        if (string.IsNullOrWhiteSpace(domain) || _badDomains.Count == 0) return null;
        var d = domain.Trim().Trim('.').ToLowerInvariant();
        if (_badDomains.Contains(d)) return d;
        var dot = d.IndexOf('.');
        while (dot > 0 && dot < d.Length - 2)
        {
            var parent = d[(dot + 1)..];
            if (_badDomains.Contains(parent)) return parent;
            dot = d.IndexOf('.', dot + 1);
        }
        return null;
    }

    private void RebuildHuntKeywordMatcher()
    {
        var map = new Dictionary<string, HuntKeywordEntry>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in _huntKeywords)
        {
            if (e.Keyword.Length >= 10) map.TryAdd(e.Keyword, e);
        }
        _huntKwByKey = map;
        _huntKwSearch = map.Count > 0
            ? SearchValues.Create(map.Keys.ToArray(), StringComparison.OrdinalIgnoreCase)
            : null;
    }

    public HuntKeywordEntry? MatchHuntKeyword(string? text)
    {
        var sv = _huntKwSearch;
        if (sv is null || string.IsNullOrEmpty(text) || text.Length < 10) return null;
        var span = text.AsSpan();
        int idx = span.IndexOfAny(sv);
        if (idx < 0) return null;
        foreach (var (kw, entry) in _huntKwByKey)
        {
            if (span[idx..].StartsWith(kw.AsSpan(), StringComparison.OrdinalIgnoreCase))
                return entry;
        }
        return null;
    }

    public List<HuntKeywordEntry> SearchHuntKeywords(string? query, int maxResults = 300)
    {
        if (string.IsNullOrWhiteSpace(query)) return _huntKeywords.Take(maxResults).ToList();
        var q = query.Trim();
        return _huntKeywords.Where(k =>
            k.Keyword.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            k.Tool.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            k.MitreId.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            k.Category.Contains(q, StringComparison.OrdinalIgnoreCase)).Take(maxResults).ToList();
    }

    public LolRmmEntry? MatchLolRmm(string? processOrText)
    {
        if (string.IsNullOrWhiteSpace(processOrText) || _lolRmmByProc.Count == 0) return null;
        var baseName = Path.GetFileName(processOrText.Trim());
        if (!string.IsNullOrEmpty(baseName) && _lolRmmByProc.TryGetValue(baseName, out var exact)) return exact;
        var lower = processOrText.ToLowerInvariant();
        foreach (var (procKey, entry) in _lolRmmByProc)
        {
            if (procKey.Length >= 7 && procKey.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && lower.Contains(procKey, StringComparison.Ordinal))
                return entry;
        }
        return null;
    }

    public HijackLibEntry? LookupHijackLib(string? dllOrPath)
    {
        if (string.IsNullOrWhiteSpace(dllOrPath) || _hijackLibs.Count == 0) return null;
        var name = Path.GetFileName(dllOrPath.Trim());
        return !string.IsNullOrEmpty(name) && _hijackLibs.TryGetValue(name, out var h) ? h : null;
    }

    public CisaKevEntry? LookupCisaKev(string? cveId)
        => !string.IsNullOrWhiteSpace(cveId) && _cisaKev.TryGetValue(cveId.Trim(), out var k) ? k : null;

    public CisaKevEntry? MatchCisaKevInText(string? text)
    {
        if (string.IsNullOrWhiteSpace(text) || _cisaKev.Count == 0 || !text.Contains("CVE-", StringComparison.OrdinalIgnoreCase)) return null;
        foreach (Match m in CveRegex().Matches(text))
        {
            if (_cisaKev.TryGetValue(m.Groups[1].Value, out var k)) return k;
        }
        return null;
    }

    public (long Bytes, string Sha256, Dictionary<string, int> Counts) ExportCompiledCorpus(string compiledDir)
    {
        var uniqueDrivers = _driversByHash.Values.DistinctBy(d => d.Sha256 + "|" + d.FileName).ToList();
        var uniqueRmm = _lolRmmByProc.Values.DistinctBy(r => r.Name).ToList();
        var portableRepos = _repoStatuses.Select(r => r with { Path = "" }).ToList();
        var dto = new TrackingDbBundle.CompiledCorpusDto
        {
            BuiltUtc = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd"),
            Lolbas = _lolbas.Values.ToList(),
            Drivers = uniqueDrivers,
            LolRmm = uniqueRmm,
            HijackLibs = _hijackLibs.Values.ToList(),
            CisaKev = _cisaKev.Values.ToList(),
            HuntKeywords = _huntKeywords.ToList(),
            Atomic = _atomic.Values.ToList(),
            SigHashes = _sigBaseHashes.ToList(),
            BadDomains = _badDomains.ToList(),
            ScannerIps = _maltrailScannerIps.ToList(),
            Rules = _externalRules,
            Repos = portableRepos,
            EvtxSamples = EvtxSampleCount
        };
        var (bytes, sha) = TrackingDbBundle.SaveBrotliJson(Path.Combine(compiledDir, TrackingDbBundle.CorpusBundleName), dto);
        var counts = new Dictionary<string, int>
        {
            ["lolbas"] = _lolbas.Count,
            ["lolDriversHashes"] = _driversByHash.Count,
            ["lolRmmEntries"] = uniqueRmm.Count,
            ["hijackLibs"] = _hijackLibs.Count,
            ["cisaKev"] = _cisaKev.Count,
            ["huntKeywords"] = _huntKeywords.Count,
            ["atomicTechniques"] = _atomic.Count,
            ["sigBaseHashes"] = _sigBaseHashes.Count,
            ["badDomains"] = _badDomains.Count,
            ["externalRules"] = _externalRules.Count,
            ["evtxSamples"] = EvtxSampleCount
        };
        return (bytes, sha, counts);
    }

    private bool TryLoadCompiledCorpus(string root)
    {
        var path = Path.Combine(root, TrackingDbBundle.CompiledFolderName, TrackingDbBundle.CorpusBundleName);
        if (!File.Exists(path)) return false;
        try
        {
            var dto = TrackingDbBundle.LoadBrotliJson<TrackingDbBundle.CompiledCorpusDto>(path);
            if (dto is null || dto.Rules.Count == 0) return false;

            _lolbas.Clear(); foreach (var e in dto.Lolbas) _lolbas[e.Name] = e;
            _driversByHash.Clear(); _driversByName.Clear();
            foreach (var d in dto.Drivers)
            {
                if (!string.IsNullOrEmpty(d.Sha256)) _driversByHash[d.Sha256] = d;
                if (!string.IsNullOrEmpty(d.Sha1)) _driversByHash[d.Sha1] = d;
                if (!string.IsNullOrEmpty(d.Md5)) _driversByHash[d.Md5] = d;
                if (!string.IsNullOrEmpty(d.FileName)) _driversByName.TryAdd(d.FileName, d);
            }
            _lolRmmByProc.Clear();
            foreach (var r in dto.LolRmm)
            {
                foreach (var pn in r.ProcessNames)
                {
                    var key = pn.ToLowerInvariant();
                    if (key.Length >= 5) _lolRmmByProc.TryAdd(key, r);
                }
            }
            _hijackLibs.Clear(); foreach (var h in dto.HijackLibs) _hijackLibs[h.DllName] = h;
            _cisaKev.Clear(); foreach (var k in dto.CisaKev) _cisaKev[k.CveId] = k;
            _huntKeywords.Clear(); _huntKeywords.AddRange(dto.HuntKeywords);
            RebuildHuntKeywordMatcher();
            _atomic.Clear(); foreach (var a in dto.Atomic) _atomic[a.TechniqueId] = a;
            _sigBaseHashes.Clear(); foreach (var h in dto.SigHashes) _sigBaseHashes.Add(h);
            _badDomains.Clear(); foreach (var dm in dto.BadDomains) _badDomains.Add(dm);
            _maltrailScannerIps.Clear(); foreach (var sip in dto.ScannerIps) _maltrailScannerIps.Add(sip);
            _externalRules.Clear(); _externalRules.AddRange(dto.Rules);
            _repoStatuses.Clear();
            foreach (var rp in dto.Repos)
                _repoStatuses.Add(rp with { Path = string.IsNullOrEmpty(rp.Path) ? Path.Combine(root, rp.Name) : rp.Path });

            var evtxDir = FindRepoDir(root, "EVTX-ATTACK-SAMPLES-");
            EvtxSamplesDir = evtxDir ?? "";
            EvtxSampleCount = dto.EvtxSamples;
            return true;
        }
        catch { return false; }
    }

    private void IndexLolRmm(string root)
    {
        var dir = FindRepoDir(root, "LOLRMM-");
        if (dir is null) return;
        var yamlDir = Path.Combine(dir, "yaml");
        if (!Directory.Exists(yamlDir)) return;
        foreach (var file in Directory.EnumerateFiles(yamlDir, "*.yaml", SearchOption.AllDirectories))
        {
            try
            {
                string name = "", cat = "RMM", website = "", desc = "";
                var procs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                bool inInstall = false;
                foreach (var raw in File.ReadLines(file).Take(90))
                {
                    var t = raw.Trim();
                    if (t.StartsWith("Name:", StringComparison.OrdinalIgnoreCase) && name.Length == 0) name = CleanYamlVal(t[5..]);
                    else if (t.StartsWith("Category:", StringComparison.OrdinalIgnoreCase)) cat = CleanYamlVal(t[9..]);
                    else if (t.StartsWith("Website:", StringComparison.OrdinalIgnoreCase) && website.Length == 0) website = CleanYamlVal(t[8..]);
                    else if (t.StartsWith("Description:", StringComparison.OrdinalIgnoreCase) && desc.Length == 0) desc = CleanYamlVal(t[12..]);
                    else if (t.StartsWith("Filename:", StringComparison.OrdinalIgnoreCase))
                    {
                        var fn = Path.GetFileName(CleanYamlVal(t[9..]));
                        if (fn.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && fn.Length >= 5 && !fn.Contains('*')) procs.Add(fn);
                    }
                    else if (t.StartsWith("OriginalFileName:", StringComparison.OrdinalIgnoreCase))
                    {
                        var fn = Path.GetFileName(CleanYamlVal(t[17..]));
                        if (fn.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && fn.Length >= 5 && !fn.Contains('*')) procs.Add(fn);
                    }
                    else if (t.StartsWith("InstallationPaths:", StringComparison.OrdinalIgnoreCase)) { inInstall = true; continue; }
                    else if (inInstall && t.StartsWith("- "))
                    {
                        var p = CleanYamlVal(t[2..]);
                        if (p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                        {
                            var bn = Path.GetFileName(p);
                            if (bn.Length >= 5 && !bn.Contains('*') && !bn.Contains('%')) procs.Add(bn);
                        }
                    }
                    else if (inInstall && !raw.StartsWith(' ') && !raw.StartsWith('\t')) inInstall = false;
                }
                if (string.IsNullOrWhiteSpace(name) || procs.Count == 0) continue;
                var entry = new LolRmmEntry(name, cat, procs.ToArray(), website, desc.Length > 220 ? desc[..220] + "…" : desc);
                foreach (var pn in procs) _lolRmmByProc.TryAdd(pn.ToLowerInvariant(), entry);
            }
            catch { }
        }
    }

    private void IndexHijackLibs(string root)
    {
        var dir = FindRepoDir(root, "HijackLibs-");
        if (dir is null) return;
        var ymlDir = Path.Combine(dir, "yml");
        if (!Directory.Exists(ymlDir)) return;
        foreach (var file in Directory.EnumerateFiles(ymlDir, "*.yml", SearchOption.AllDirectories))
        {
            try
            {
                string dll = "", vendor = "";
                var exes = new List<string>(3);
                var locs = new List<string>(3);
                bool inLoc = false;
                foreach (var raw in File.ReadLines(file).Take(70))
                {
                    var t = raw.Trim();
                    if (t.StartsWith("Name:", StringComparison.OrdinalIgnoreCase) && dll.Length == 0) dll = CleanYamlVal(t[5..]);
                    else if (t.StartsWith("Vendor:", StringComparison.OrdinalIgnoreCase) && vendor.Length == 0) vendor = CleanYamlVal(t[7..]);
                    else if (t.StartsWith("ExpectedLocations:", StringComparison.OrdinalIgnoreCase)) { inLoc = true; continue; }
                    else if (t.StartsWith("VulnerableExecutables:", StringComparison.OrdinalIgnoreCase)) { inLoc = false; continue; }
                    else if (inLoc && t.StartsWith("- ") && locs.Count < 3) locs.Add(CleanYamlVal(t[2..]));
                    else if (!inLoc && t.StartsWith("- Path:", StringComparison.OrdinalIgnoreCase) && exes.Count < 3) exes.Add(Path.GetFileName(CleanYamlVal(t[7..])));
                }
                if (string.IsNullOrWhiteSpace(dll) || !dll.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) continue;
                _hijackLibs.TryAdd(dll.ToLowerInvariant(), new HijackLibEntry(dll, vendor, string.Join(", ", exes), string.Join(" | ", locs)));
            }
            catch { }
        }
    }

    private void IndexCisaKev(string root)
    {
        var p = Path.Combine(root, @"CISA-KEV\known_exploited_vulnerabilities.json");
        if (!File.Exists(p)) return;
        try
        {
            using var fs = File.OpenRead(p);
            using var doc = JsonDocument.Parse(fs);
            if (!doc.RootElement.TryGetProperty("vulnerabilities", out var arr)) return;
            foreach (var v in arr.EnumerateArray())
            {
                var cve = v.TryGetProperty("cveID", out var cEl) ? cEl.GetString() ?? "" : "";
                if (string.IsNullOrEmpty(cve)) continue;
                var vendor = v.TryGetProperty("vendorProject", out var vEl) ? vEl.GetString() ?? "" : "";
                var prod = v.TryGetProperty("product", out var pEl) ? pEl.GetString() ?? "" : "";
                var name = v.TryGetProperty("vulnerabilityName", out var nEl) ? nEl.GetString() ?? "" : "";
                var rw = v.TryGetProperty("knownRansomwareCampaignUse", out var rEl) &&
                         string.Equals(rEl.GetString(), "Known", StringComparison.OrdinalIgnoreCase);
                var added = v.TryGetProperty("dateAdded", out var aEl) ? aEl.GetString() ?? "" : "";
                var due = v.TryGetProperty("dueDate", out var dEl) ? dEl.GetString() ?? "" : "";
                _cisaKev[cve] = new CisaKevEntry(cve, vendor, prod, name, rw, added, due);
            }
        }
        catch { }
    }

    private void IndexThreatHuntingKeywords(string root)
    {
        var dir = FindRepoDir(root, "ThreatHunting-Keywords-");
        if (dir is null) return;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var csvName in new[] { "offensive_tool_keyword.csv", "RMM_detection.csv" })
        {
            var path = Path.Combine(dir, csvName);
            if (!File.Exists(path)) continue;
            try
            {
                bool header = true;
                foreach (var line in File.ReadLines(path))
                {
                    if (header) { header = false; continue; }
                    if (_huntKeywords.Count >= 4000) break;
                    var cols = SplitSimpleCsv(line);
                    if (cols.Count < 16) continue;
                    var kw = cols[0].Trim('*', ' ', '"');
                    if (kw.Length < 6 || kw.Length > 64 || !seen.Add(kw)) continue;
                    var tool = cols[3].Trim('"');
                    var mitre = MitreRegex().Match(cols[5]).Value.ToUpperInvariant();
                    var cat = cols[9].Trim('"');
                    int sev = int.TryParse(cols[15].Trim('"'), out var sc) ? sc : 7;
                    if (sev >= 9)
                        _huntKeywords.Add(new HuntKeywordEntry(kw, tool, mitre, cat, sev));
                }
            }
            catch { }
        }
    }

    private static List<string> SplitSimpleCsv(string line)
    {
        var res = new List<string>(24);
        bool inQ = false;
        var cur = new System.Text.StringBuilder(64);
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '"')
            {
                if (inQ && i + 1 < line.Length && line[i + 1] == '"') { cur.Append('"'); i++; }
                else inQ = !inQ;
            }
            else if (c == ',' && !inQ) { res.Add(cur.ToString()); cur.Clear(); }
            else cur.Append(c);
        }
        res.Add(cur.ToString());
        return res;
    }

    public AtomicRefEntry? LookupAtomic(string? mitreId)
    {
        if (string.IsNullOrWhiteSpace(mitreId)) return null;
        return _atomic.TryGetValue(mitreId.Trim().ToUpperInvariant(), out var a) ? a : null;
    }

    public EventIdRefInfo? LookupEventId(int? eventId)
        => eventId.HasValue && _eventIdRefs.TryGetValue(eventId.Value, out var info) ? info : null;

    public List<ExternalRuleEntry> SearchExternalRules(string? query, string? repo = null, string? severity = null, int maxResults = 500)
    {
        lock (_lock)
        {
            IEnumerable<ExternalRuleEntry> q = _externalRules;
            if (!string.IsNullOrWhiteSpace(repo) && !repo.Equals("All Repos", StringComparison.OrdinalIgnoreCase))
                q = q.Where(r => r.Repo.Equals(repo, StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrWhiteSpace(severity) && !severity.Equals("All", StringComparison.OrdinalIgnoreCase))
                q = q.Where(r => r.Severity.Equals(severity, StringComparison.OrdinalIgnoreCase));
            if (!string.IsNullOrWhiteSpace(query))
            {
                var term = query.Trim();
                q = q.Where(r =>
                    r.Title.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    r.MitreId.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    r.Repo.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    r.Keywords.Any(k => k.Contains(term, StringComparison.OrdinalIgnoreCase)) ||
                    r.EventIds.Any(id => id.ToString().Equals(term, StringComparison.Ordinal)));
            }
            return q.Take(maxResults).ToList();
        }
    }

    public List<HuntMatchResult> HuntEventsWithCorpus(IReadOnlyList<UnifiedLogEvent> events, string? repoFilter = null, int maxHits = 400)
    {
        List<ExternalRuleEntry> rules;
        lock (_lock)
        {
            rules = string.IsNullOrWhiteSpace(repoFilter) || repoFilter.Equals("All Repos", StringComparison.OrdinalIgnoreCase)
                ? _externalRules.Where(r => r.Keywords.Length > 0).ToList()
                : _externalRules.Where(r => r.Repo.Equals(repoFilter, StringComparison.OrdinalIgnoreCase) && r.Keywords.Length > 0).ToList();
        }
        var hits = new List<HuntMatchResult>();
        if (rules.Count == 0 || events.Count == 0) return hits;

        // Index rules by EventID for fast O(matched) lookup instead of O(events × rules)
        var byEvId = new Dictionary<int, List<ExternalRuleEntry>>();
        var genericRules = new List<ExternalRuleEntry>();
        foreach (var r in rules)
        {
            if (r.EventIds.Length > 0)
            {
                foreach (var eid in r.EventIds)
                {
                    if (!byEvId.TryGetValue(eid, out var lst)) { lst = []; byEvId[eid] = lst; }
                    lst.Add(r);
                }
            }
            else if (r.Keywords.Length >= 2)
            {
                genericRules.Add(r);
            }
        }

        foreach (var ev in events)
        {
            if (hits.Count >= maxHits) break;
            var combined = $"{ev.CommandLine} {ev.Message} {ev.ProcessName}";
            if (ev.EventId.HasValue && byEvId.TryGetValue(ev.EventId.Value, out var evRules))
            {
                foreach (var r in evRules)
                {
                    if (r.Keywords.Any(k => k.Length >= 4 && combined.Contains(k, StringComparison.OrdinalIgnoreCase)))
                    {
                        hits.Add(new HuntMatchResult
                        {
                            TimestampUtc = ev.TimestampUtc,
                            Source = $"{ev.SourceName} [{r.Repo}]",
                            Severity = r.Severity,
                            EventId = ev.EventId,
                            RuleTitle = r.Title,
                            MatchedOn = r.Keywords.First(k => k.Length >= 4 && combined.Contains(k, StringComparison.OrdinalIgnoreCase)),
                            Snippet = combined.Length > 220 ? combined[..220] + "…" : combined
                        });
                        if (hits.Count >= maxHits) return hits;
                        break; // One best rule hit per event per ID bucket to reduce noise
                    }
                }
            }
        }
        return hits;
    }

    public string ReadRuleFile(ExternalRuleEntry entry)
    {
        if (string.IsNullOrEmpty(TrackingDbRoot)) return "(Tracking DB root not found)";
        if (string.IsNullOrWhiteSpace(entry.RelativePath) || entry.RelativePath.Contains(".."))
            return "(Blocked invalid rule path)";

        var rootFull = Path.GetFullPath(TrackingDbRoot);
        var full = Path.GetFullPath(Path.Combine(rootFull, entry.RelativePath));
        if (!full.StartsWith(rootFull, StringComparison.OrdinalIgnoreCase))
            return "(Blocked path outside Tracking DB)";

        try
        {
            if (File.Exists(full))
            {
                var text = File.ReadAllText(full);
                return text.Length > 32768 ? text[..32768] + "\n… [truncated]" : text;
            }

            // Fallback: read directly out of lossless ZIP archives inside Tracking DB\archives\
            var archivesDir = Path.Combine(rootFull, TrackingDbBundle.ArchivesFolderName);
            var normEntry = entry.RelativePath.Replace('\\', '/').TrimStart('/');
            if (Directory.Exists(archivesDir))
            {
                var topFolder = normEntry.Split('/')[0];
                var candidateZips = new[]
                {
                    Path.Combine(archivesDir, topFolder + ".zip"),
                    Path.Combine(archivesDir, "raw-feeds-and-refs.zip")
                };
                foreach (var zp in candidateZips)
                {
                    if (!File.Exists(zp)) continue;
                    using var za = ZipFile.OpenRead(zp);
                    var ze = za.GetEntry(normEntry)
                        ?? za.Entries.FirstOrDefault(e => string.Equals(e.FullName, normEntry, StringComparison.OrdinalIgnoreCase));
                    if (ze is null) continue;
                    using var sr = new StreamReader(ze.Open());
                    var text = sr.ReadToEnd();
                    return text.Length > 32768 ? text[..32768] + "\n… [truncated]" : text;
                }
            }

            return $"(Rule file not found on disk or in archives: {entry.RelativePath})";
        }
        catch (Exception ex) { return $"(Error reading rule: {ex.Message})"; }
    }

    public List<CorpusFolderStatus> GetCorpusStatuses()
    {
        lock (_lock) return _repoStatuses.ToList();
    }

    // ─── Indexers ─────────────────────────────────────────────────────────────────────────────────

    private static string? FindRepoDir(string root, string prefix)
    {
        try
        {
            return Directory.EnumerateDirectories(root)
                .FirstOrDefault(d => Path.GetFileName(d).StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
        }
        catch { return null; }
    }

    private void IndexLolbas(string root)
    {
        var dir = FindRepoDir(root, "LOLBAS-");
        if (dir is null) return;
        var ymlRoot = Path.Combine(dir, "yml");
        if (!Directory.Exists(ymlRoot)) return;
        foreach (var file in Directory.EnumerateFiles(ymlRoot, "*.yml", SearchOption.AllDirectories))
        {
            try
            {
                string name = "", desc = "", mitre = "", cat = Path.GetFileName(Path.GetDirectoryName(file) ?? "LOLBin"), sampleCmd = "";
                foreach (var raw in File.ReadLines(file).Take(90))
                {
                    var t = raw.Trim();
                    if (name.Length == 0 && t.StartsWith("Name:", StringComparison.OrdinalIgnoreCase)) name = CleanYamlVal(t[5..]);
                    else if (desc.Length == 0 && t.StartsWith("Description:", StringComparison.OrdinalIgnoreCase)) desc = CleanYamlVal(t[12..]);
                    else if (mitre.Length == 0 && t.StartsWith("MitreID:", StringComparison.OrdinalIgnoreCase)) mitre = CleanYamlVal(t[8..]);
                    else if (sampleCmd.Length == 0 && t.StartsWith("- Command:", StringComparison.OrdinalIgnoreCase)) sampleCmd = CleanYamlVal(t[10..]);
                }
                if (name.Length > 0)
                    _lolbas[name] = new LolbasEntry(name, desc, mitre, cat, sampleCmd, Path.GetRelativePath(root, file));
            }
            catch { }
        }
    }

    private void IndexLolDrivers(string root)
    {
        var dir = FindRepoDir(root, "LOLDrivers-");
        if (dir is null) return;
        var ymlDir = Path.Combine(dir, "yaml");
        if (!Directory.Exists(ymlDir)) return;
        foreach (var file in Directory.EnumerateFiles(ymlDir, "*.yaml", SearchOption.AllDirectories))
        {
            try
            {
                string name = "", cat = "", mitre = "T1068", desc = "", sha256 = "", sha1 = "", md5 = "", fn = "", firstTag = "", product = "";
                bool inTags = false;
                foreach (var raw in File.ReadLines(file).Take(160))
                {
                    var t = raw.Trim();
                    if (t.StartsWith("Tags:", StringComparison.OrdinalIgnoreCase)) { inTags = true; continue; }
                    if (inTags)
                    {
                        if (t.StartsWith("- ")) { if (firstTag.Length == 0) firstTag = CleanYamlVal(t[2..]); continue; }
                        inTags = false;
                    }
                    if (name.Length == 0 && t.StartsWith("Name:", StringComparison.OrdinalIgnoreCase)) name = CleanYamlVal(t[5..]);
                    else if (product.Length == 0 && t.StartsWith("Product:", StringComparison.OrdinalIgnoreCase)) product = CleanYamlVal(t[8..]);
                    else if (cat.Length == 0 && t.StartsWith("Category:", StringComparison.OrdinalIgnoreCase)) cat = CleanYamlVal(t[9..]);
                    else if (desc.Length == 0 && t.StartsWith("Description:", StringComparison.OrdinalIgnoreCase)) desc = CleanYamlVal(t[12..]);
                    else if (t.StartsWith("MitreID:", StringComparison.OrdinalIgnoreCase)) mitre = CleanYamlVal(t[8..]);
                    else if (fn.Length == 0 && t.StartsWith("Filename:", StringComparison.OrdinalIgnoreCase)) fn = CleanYamlVal(t[9..]);
                    else if (sha256.Length == 0 && t.StartsWith("SHA256:", StringComparison.OrdinalIgnoreCase))
                    {
                        var h = CleanYamlVal(t[7..]).ToLowerInvariant();
                        if (h.Length == 64) sha256 = h;
                    }
                    else if (sha1.Length == 0 && t.StartsWith("SHA1:", StringComparison.OrdinalIgnoreCase))
                    {
                        var h = CleanYamlVal(t[5..]).ToLowerInvariant();
                        if (h.Length == 40) sha1 = h;
                    }
                    else if (md5.Length == 0 && t.StartsWith("MD5:", StringComparison.OrdinalIgnoreCase))
                    {
                        var h = CleanYamlVal(t[4..]).ToLowerInvariant();
                        if (h.Length == 32) md5 = h;
                    }
                }
                if (sha256.Length == 64 || sha1.Length == 40 || md5.Length == 32)
                {
                    var label = name.Length > 0 ? name : (product.Length > 0 ? product : (firstTag.Length > 0 ? firstTag : fn));
                    var entry = new LolDriverEntry(label, cat, mitre, sha256, sha1, md5, fn.Length > 0 ? fn : firstTag, desc, Path.GetRelativePath(root, file));
                    if (sha256.Length == 64) _driversByHash[sha256] = entry;
                    if (sha1.Length == 40) _driversByHash[sha1] = entry;
                    if (md5.Length == 32) _driversByHash[md5] = entry;
                    var keyName = entry.FileName;
                    if (keyName.Length >= 5 && keyName.EndsWith(".sys", StringComparison.OrdinalIgnoreCase))
                        _driversByName.TryAdd(keyName, entry);
                }
            }
            catch { }
        }
    }

    private void IndexAtomicRedTeam(string root)
    {
        var dir = FindRepoDir(root, "atomic-red-team-");
        if (dir is null) return;
        var atomics = Path.Combine(dir, "atomics");
        if (!Directory.Exists(atomics)) return;
        foreach (var tdir in Directory.EnumerateDirectories(atomics, "T*"))
        {
            var tid = Path.GetFileName(tdir);
            var yml = Path.Combine(tdir, tid + ".yaml");
            if (!File.Exists(yml)) continue;
            try
            {
                var names = new List<string>(6);
                int count = 0;
                foreach (var line in File.ReadLines(yml).Take(400))
                {
                    var t = line.Trim();
                    if (t.StartsWith("- name:", StringComparison.OrdinalIgnoreCase))
                    {
                        count++;
                        if (names.Count < 4) names.Add(CleanYamlVal(t[7..]));
                    }
                }
                if (count > 0)
                    _atomic[tid.ToUpperInvariant()] = new AtomicRefEntry(tid.ToUpperInvariant(), count, string.Join(" · ", names), Path.GetRelativePath(root, yml));
            }
            catch { }
        }
    }

    private void IndexSignatureBase(string root)
    {
        var dir = FindRepoDir(root, "signature-base-");
        if (dir is null) return;
        var iocDir = Path.Combine(dir, "iocs");
        if (!Directory.Exists(iocDir)) return;
        foreach (var file in Directory.EnumerateFiles(iocDir, "*.txt", SearchOption.AllDirectories).Take(20))
        {
            try
            {
                var fn = Path.GetFileName(file).ToLowerInvariant();
                if (fn.Contains("hash"))
                {
                    foreach (var line in File.ReadLines(file).Take(50000))
                    {
                        if (line.Length < 32 || line[0] == '#') continue;
                        var m = Sha256Regex().Match(line);
                        if (m.Success) { _sigBaseHashes.Add(m.Value); continue; }
                        var m32 = Md5Regex().Match(line);
                        if (m32.Success) _sigBaseHashes.Add(m32.Value);
                    }
                }
                else if (fn.Contains("c2") || fn.Contains("domain") || fn.Contains("url"))
                {
                    foreach (var line in File.ReadLines(file).Take(50000))
                    {
                        if (line.Length < 5 || line[0] == '#') continue;
                        var tok = line.Split(';', '\t', ' ')[0].Trim().ToLowerInvariant();
                        if (tok.Contains('.') && !tok.Contains('/') && !tok.Contains(' ') && tok.Length <= 120)
                            _badDomains.Add(tok);
                    }
                }
            }
            catch { }
        }
    }

    private void IndexMaltrailCompact(string root)
    {
        var dir = FindRepoDir(root, "maltrail-");
        if (dir is null) return;
        // Support both historical trails\static\malware and current data\mass_scanner.txt layouts
        var trailsDir = Path.Combine(dir, "trails", "static", "malware");
        if (Directory.Exists(trailsDir))
        {
            int added = 0;
            foreach (var file in Directory.EnumerateFiles(trailsDir, "*.txt", SearchOption.AllDirectories))
            {
                if (added >= 100_000) break;
                try
                {
                    foreach (var line in File.ReadLines(file))
                    {
                        var t = line.Trim();
                        if (t.Length < 5 || t[0] == '#') continue;
                        var host = t.Split('/', ' ', '\t')[0].ToLowerInvariant();
                        if (host.Length is >= 5 and <= 100 && host.Contains('.') && !char.IsDigit(host[^1]))
                        {
                            if (_badDomains.Add(host)) added++;
                        }
                        if (added >= 100_000) break;
                    }
                }
                catch { }
            }
        }
        var scannerFile = Path.Combine(dir, "data", "mass_scanner.txt");
        if (File.Exists(scannerFile))
        {
            try
            {
                foreach (var line in File.ReadLines(scannerFile).Take(100_000))
                {
                    var t = line.Trim();
                    if (t.Length < 7 || t[0] == '#') continue;
                    var tok = t.Split(' ', '\t', ',')[0].Trim();
                    if (System.Net.IPAddress.TryParse(tok, out var ip))
                        _maltrailScannerIps.Add(ip.ToString());
                }
            }
            catch { }
        }
    }

    private void IndexYamlRuleRepo(string root, string dirPrefix, string repoName, string[] subDirs)
    {
        var dir = FindRepoDir(root, dirPrefix);
        if (dir is null) return;
        int count = 0;
        foreach (var sub in subDirs)
        {
            var sd = Path.Combine(dir, sub);
            if (!Directory.Exists(sd)) continue;
            foreach (var file in Directory.EnumerateFiles(sd, "*.yml", SearchOption.AllDirectories))
            {
                if (count >= MaxIndexedRulesPerRepo) return;
                if (ParseCompactRuleFile(root, repoName, file) is { } r) { _externalRules.Add(r); count++; }
            }
        }
    }

    private void IndexElasticTomlRepo(string root)
    {
        var dir = FindRepoDir(root, "detection-rules-");
        if (dir is null) return;
        foreach (var sub in new[] { "windows", "network", "cross-platform", "threat_intel" })
        {
            var sd = Path.Combine(dir, "rules", sub);
            if (!Directory.Exists(sd)) continue;
            foreach (var file in Directory.EnumerateFiles(sd, "*.toml", SearchOption.AllDirectories))
            {
                if (ParseCompactRuleFile(root, "Elastic", file) is { } r) _externalRules.Add(r);
            }
        }
    }

    private void IndexSplunkYamlRepo(string root)
    {
        var dir = FindRepoDir(root, "security_content-");
        if (dir is null) return;
        foreach (var sub in new[] { "endpoint", "network", "application", "web", "cloud" })
        {
            var detDir = Path.Combine(dir, "detections", sub);
            if (!Directory.Exists(detDir)) continue;
            foreach (var file in Directory.EnumerateFiles(detDir, "*.yml", SearchOption.AllDirectories))
            {
                if (ParseCompactRuleFile(root, "Splunk", file) is { } r) _externalRules.Add(r);
            }
        }
    }

    private void IndexSentinelYamlRepo(string root)
    {
        var dir = FindRepoDir(root, "Azure-Sentinel-");
        if (dir is null) return;
        int count = 0;
        foreach (var sub in new[] { "Solutions", "Detections" })
        {
            var detDir = Path.Combine(dir, sub);
            if (!Directory.Exists(detDir)) continue;
            foreach (var file in Directory.EnumerateFiles(detDir, "*.yaml", SearchOption.AllDirectories))
            {
                if (count >= MaxIndexedRulesPerRepo) return;
                if (sub == "Solutions" && !file.Contains("Analytic Rules", StringComparison.OrdinalIgnoreCase)) continue;
                if (ParseCompactRuleFile(root, "Sentinel", file) is { } r) { _externalRules.Add(r); count++; }
            }
        }
    }

    private static ExternalRuleEntry? ParseCompactRuleFile(string root, string repo, string file)
    {
        try
        {
            string title = "", sev = "Medium", mitre = "";
            var eventIds = new HashSet<int>();
            var keywords = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var raw in File.ReadLines(file).Take(95))
            {
                var t = raw.Trim();
                if (title.Length == 0 && (t.StartsWith("title:", StringComparison.OrdinalIgnoreCase) || t.StartsWith("name:", StringComparison.OrdinalIgnoreCase)))
                {
                    var idx = t.IndexOf(':') + 1;
                    title = CleanYamlVal(t[idx..]);
                }
                else if (title.Length == 0 && t.StartsWith("name =", StringComparison.OrdinalIgnoreCase))
                {
                    title = CleanYamlVal(t[(t.IndexOf('=') + 1)..]);
                }
                else if (t.StartsWith("level:", StringComparison.OrdinalIgnoreCase) || t.StartsWith("severity:", StringComparison.OrdinalIgnoreCase) || t.StartsWith("severity =", StringComparison.OrdinalIgnoreCase))
                {
                    var v = t[(t.IndexOfAny([':', '=']) + 1)..].Trim().Trim('"', '\'');
                    if (v.Contains("crit", StringComparison.OrdinalIgnoreCase)) sev = "Critical";
                    else if (v.Contains("high", StringComparison.OrdinalIgnoreCase)) sev = "High";
                    else if (v.Contains("low", StringComparison.OrdinalIgnoreCase)) sev = "Low";
                    else sev = "Medium";
                }
                if (mitre.Length == 0)
                {
                    var mm = MitreRegex().Match(t);
                    if (mm.Success) mitre = mm.Groups[1].Value.ToUpperInvariant();
                }
                foreach (Match em in EventIdRegex().Matches(t))
                {
                    if (int.TryParse(em.Groups[1].Value, out var eid) && eid is > 0 and < 65536)
                        eventIds.Add(eid);
                }
                if (t.StartsWith("- '") || t.StartsWith("- \""))
                {
                    var kw = t[2..].Trim().Trim('\'', '"', '*', '\\');
                    if (kw.Length is >= 5 and <= 40 && !kw.Contains(' ')) keywords.Add(kw);
                }
            }
            if (string.IsNullOrWhiteSpace(title)) return null;
            return new ExternalRuleEntry(repo, title, sev, mitre, eventIds.Take(8).ToArray(), keywords.Take(6).ToArray(), Path.GetRelativePath(root, file));
        }
        catch { return null; }
    }

    private void CatalogAllFolders(string root)
    {
        var map = new (string Prefix, string Cat, string Role)[]
        {
            ("atomic-red-team-", "Purple Team", "MITRE test validation references"),
            ("CISA-KEV", "Vuln Intel", "Official CISA Known Exploited Vulnerabilities (1,870 CVEs)"),
            ("LOLRMM-", "RMM Abuse DB", "Remote Monitoring & Management abuse catalog (WLMM-156)"),
            ("HijackLibs-", "DLL Hijack DB", "DLL sideloading & search-order hijack catalog (WLMM-157)"),
            ("ThreatHunting-Keywords-", "Hunt Corpus", "mthcht high-severity DFIR hunting keywords"),
            ("CINS-Army", "Threat Feed", "CINSscore active attacker IP blocklist (WLMM-153)"),
            ("EmergingThreats", "Threat Feed", "ET compromised IP blocklist (WLMM-153)"),
            ("DShield", "Threat Feed", "SANS ISC DShield top attacking /24 blocks (WLMM-153)"),
            ("GreenSnow", "Threat Feed", "GreenSnow brute-force/botnet blocklist (WLMM-153)"),
            ("BlocklistDE", "Threat Feed", "Blocklist.de server attacker IP list (WLMM-153)"),
            ("OpenPhish", "Phishing Feed", "Live verified phishing URL domains (WLMM-155)"),
            ("AbuseCH-Feodo", "Threat Feed", "Abuse.ch Feodo botnet C2 IPs (WLMM-152)"),
            ("AbuseCH-URLhaus", "Malware Domains", "URLhaus malware distribution hosts (WLMM-155)"),
            ("AbuseCH-SSLBL", "TLS Fingerprints", "Abuse.ch Suricata JA3 C2 fingerprints"),
            ("wlmm-compiled", "Compiled Pack", "Brotli-compressed fast portable WLMM runtime packs"),
            ("archives", "Lossless Archive", "Compressed full original repository ZIP archives"),
            ("C2IntelFeeds", "Threat Feed", "Active 30-day C2 IP feed (WLMM-146)"),
            ("detection-rules-", "Rule Corpus", "Elastic Windows detection rules (indexed)"),
            ("protections-artifacts-", "Signatures", "Elastic YARA / protection artifacts"),
            ("EVTX-ATTACK-SAMPLES-", "Samples", "Attack EVTX samples for offline Hunt"),
            ("FireHOL", "Threat Feed", "FireHOL Level 1 CIDR blocklist (WLMM-147)"),
            ("Hagezi-TIF", "Threat Feed", "Threat Intelligence malicious domains (WLMM-148)"),
            ("hayabusa-rules-", "Rule Corpus", "Hayabusa Windows Sigma rules (indexed)"),
            ("IPsum", "Threat Feed", "IPsum multi-blacklist IPv4 feed (WLMM-127/128)"),
            ("LOLBAS-", "Abuse DB", "LOLBins/Scripts/Libraries enrichment"),
            ("LOLDrivers-", "BYOVD DB", "Vulnerable driver hashes (WLMM-149)"),
            ("maltrail-", "Threat Feed", "Malware/C2 domain trails (indexed)"),
            ("awesome-lists-", "Reference", "Curated DFIR/SOC threat lists"),
            ("sigma-", "Rule Corpus", "SigmaHQ detection rules (indexed)"),
            ("signature-base-", "IOC / YARA", "Neo23x0 hash & C2 IOC feeds (indexed)"),
            ("security_content-", "Rule Corpus", "Splunk endpoint rules (indexed)"),
            ("sysmon-modular-", "Sysmon", "Modular Sysmon config reference"),
            ("Azure-Sentinel-", "Rule Corpus", "Sentinel Analytic Rules (indexed)"),
            ("DeepBlueCLI-", "DFIR Script", "PowerShell EVTX hunt reference"),
            ("EnableWindowsLogSettings-", "Baseline", "Windows logging policy reference"),
            ("Event-Forwarding-Guidance-", "Baseline", "NSA WEF guidance reference"),
            ("EVTX-ETW-Resources-", "Reference", "EVTX/ETW telemetry catalog"),
            ("evtx-baseline-", "Baseline", "Clean OS baseline EVTX reference"),
            ("EVTX-to-MITRE-Attack-", "Mapping", "EVTX-to-MITRE mapping reference"),
            ("OSSEM-DD-", "Schema", "OSSEM data dictionary reference"),
            ("Security-Datasets-", "Datasets", "Mordor / OTRF attack datasets"),
            ("ToolAnalysisResultSheet-", "Reference", "JPCERT tool artifact matrix"),
            ("WELA-", "DFIR Tool", "Yamato WELA log analysis reference"),
            ("Windows-auditing-baseline-", "Baseline", "Audit policy baseline reference"),
            ("windows-event-forwarding-", "Baseline", "Palantir WEF subscriptions"),
            ("MaxMind", "GeoIP MMDB", "GeoLite2 City / ASN / Country"),
            ("DB-IP", "GeoIP MMDB", "DB-IP City & ASN Lite"),
            ("IPinfo", "GeoIP MMDB", "IPinfo Lite ASN/Geo"),
            ("IP2Location", "GeoIP MMDB", "DB11 / ASN / PX10 / Flags / Countries"),
            ("Spamhaus", "Threat Feed", "Spamhaus DROP v4/v6 CIDRs (WLMM-126)"),
            ("ne_110m_", "Vector Map", "Natural Earth 1:110m country polygons")
        };

        foreach (var d in Directory.EnumerateDirectories(root).OrderBy(x => Path.GetFileName(x)))
        {
            var name = Path.GetFileName(d);
            var hit = map.FirstOrDefault(m => name.StartsWith(m.Prefix, StringComparison.OrdinalIgnoreCase));
            int fileCount = 0; long bytes = 0;
            try
            {
                foreach (var f in Directory.EnumerateFiles(d, "*", SearchOption.AllDirectories))
                {
                    fileCount++;
                    bytes += new FileInfo(f).Length;
                    if (fileCount >= 25000) break;
                }
            }
            catch { }
            var szStr = bytes >= 1024 * 1024 ? $"{bytes / (1024.0 * 1024.0):0.0} MB" : $"{bytes / 1024.0:0.0} KB";
            var fcStr = fileCount >= 25000 ? "25,000+ files" : $"{fileCount:N0} files";
            _repoStatuses.Add(new CorpusFolderStatus(
                name,
                hit.Cat ?? "Archive",
                "Installed",
                $"{fcStr} · {szStr}",
                hit.Role ?? "Reference dataset",
                d));
        }
    }

    private static string CleanYamlVal(string s)
        => s.Trim().Trim('\'', '"').TrimStart('|', '>').Trim();

    private static Dictionary<int, EventIdRefInfo> BuildCoreEventIdRefs() => new()
    {
        [4624] = new(4624, "Successful Logon", "An account successfully logged on. Inspect LogonType (3=Network, 10=RDP, 2=Interactive), Source IP, and TargetUserName.", "T1078"),
        [4625] = new(4625, "Failed Logon", "An account failed to log on. High volume indicates brute-force, password spraying, or credential stuffing.", "T1110"),
        [4648] = new(4648, "Explicit Credentials Logon", "A process attempted logon using explicit credentials (e.g., RunAs, lateral movement tools).", "T1078 / T1134"),
        [4662] = new(4662, "AD Object Operation", "Operation on Active Directory object; replication GUIDs indicate DCSync attacks.", "T1003.006"),
        [4672] = new(4672, "Special Privileges Assigned", "Admin-equivalent privileges assigned to a new logon session (normal for SYSTEM/services; watch non-service users).", "T1078.002"),
        [4688] = new(4688, "Process Creation", "New process created. Inspect NewProcessName, ParentProcessName, and CommandLine (requires CmdLine auditing).", "T1059"),
        [4697] = new(4697, "Service Installed (Security)", "A new service was installed — common persistence & PsExec lateral movement artifact.", "T1543.003"),
        [4698] = new(4698, "Scheduled Task Created", "A scheduled task was created — high-value persistence indicator.", "T1053.005"),
        [4720] = new(4720, "User Account Created", "A new local or domain user account was created.", "T1136"),
        [4732] = new(4732, "Member Added to Local Group", "A member was added to a security-enabled local group (e.g. Administrators).", "T1098"),
        [4768] = new(4768, "Kerberos TGT Requested", "Kerberos Ticket Granting Ticket requested; RC4 encryption without pre-auth may signal AS-REP Roasting.", "T1558.004"),
        [4769] = new(4769, "Kerberos Service Ticket", "Service ticket requested; RC4 (0x17) requests from user accounts indicate Kerberoasting.", "T1558.003"),
        [4776] = new(4776, "NTLM Credential Validation", "Domain controller or workstation validated NTLM credentials.", "T1550.002"),
        [1102] = new(1102, "Security Audit Log Cleared", "CRITICAL anti-forensics indicator: Security event log was wiped.", "T1070.001"),
        [104]  = new(104,  "System/App Event Log Cleared", "An event log channel was cleared (anti-forensics / tampering).", "T1070.001"),
        [4104] = new(4104, "PowerShell Script Block", "De-obfuscated PowerShell script block executed on host.", "T1059.001"),
        [7045] = new(7045, "New Service Installed (System)", "Service installed via SCM — check ImagePath for temp/LOLBin/PsExec paths.", "T1543.003"),
        [1116] = new(1116, "Defender Malware Detected", "Microsoft Defender flagged a malicious artifact.", "T1204"),
        [5001] = new(5001, "Defender Real-Time Disabled", "Microsoft Defender real-time protection was turned off.", "T1562.001"),
        [5007] = new(5007, "Defender Config Changed", "Defender policy/exclusions modified — review added paths.", "T1562.001"),
        [1149] = new(1149, "RDP Auth Succeeded", "Remote Desktop Services received a successful network authentication.", "T1021.001"),
        [5861] = new(5861, "WMI Permanent Subscription", "WMI event filter-to-consumer persistence registered.", "T1546.003"),
        [8004] = new(8004, "NTLM Audit Event", "Legacy NTLM authentication audited — check for relay/coercion.", "T1557.001"),
        [2889] = new(2889, "Unsigned LDAP Bind", "Client performed unsigned LDAP bind to Domain Controller.", "T1557"),
        [1]    = new(1,    "Sysmon Process Create", "Full command line, parent chain, and cryptographic hashes of created process.", "T1059"),
        [3]    = new(3,    "Sysmon Network Connection", "Process-to-IP/port TCP/UDP telemetry enriched by WLMM Tracking DB.", "T1071"),
        [6]    = new(6,    "Sysmon Driver Loaded", "Kernel driver loaded — cross-checked against LOLDrivers BYOVD hashes (WLMM-149).", "T1068"),
        [8]    = new(8,    "Sysmon CreateRemoteThread", "Cross-process thread injection indicator.", "T1055"),
        [10]   = new(10,   "Sysmon ProcessAccess", "Process handle opened — watch LSASS access (credential dumping).", "T1003.001"),
        [11]   = new(11,   "Sysmon FileCreate", "File created — useful for payload drops & ransomware notes.", "T1105"),
        [13]   = new(13,   "Sysmon RegistryValueSet", "Registry value modified — persistence & defense evasion.", "T1112"),
        [17]   = new(17,   "Sysmon PipeEvent Created", "Named pipe created — watch CobaltStrike / PsExec patterns.", "T1071"),
        [22]   = new(22,   "Sysmon DNSEvent Query", "Process DNS query — cross-checked against Hagezi TIF & Maltrail domains.", "T1071.004"),
        [25]   = new(25,   "Sysmon ProcessTampering", "Process hollowing / herpaderping detected.", "T1055.012")
    };
}
