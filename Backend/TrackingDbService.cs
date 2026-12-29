using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Wlm.Backend;

public sealed record IpEnrichment
{
    public required string Ip { get; init; }
    public bool IsPublic { get; init; }
    public string CountryCode { get; init; } = "";
    public string CountryName { get; init; } = "";
    public string Continent { get; init; } = "";
    public string Region { get; init; } = "";
    public string City { get; init; } = "";
    public string PostalCode { get; init; } = "";
    public string TimeZone { get; init; } = "";
    public string Capital { get; init; } = "";
    public double? Latitude { get; init; }
    public double? Longitude { get; init; }
    public string Asn { get; init; } = "";
    public string AsnOrg { get; init; } = "";
    public string AsnDomain { get; init; } = "";
    public string ProxyType { get; init; } = "";
    public string UsageType { get; init; } = "";
    public string ThreatType { get; init; } = "";
    public string Provider { get; init; } = "";
    public int FraudScore { get; init; }
    public bool IsTor { get; init; }
    public bool IsProxyOrVpn { get; init; }
    public bool IsHosting { get; init; }
    public string SpamhausSblId { get; init; } = "";
    public string C2FeedLabel { get; init; } = "";
    public bool IsFireHol { get; init; }
    public string MaltrailScannerLabel { get; init; } = "";
    public string MaltrailWorstAsn { get; init; } = "";
    public bool IsFeodoC2 { get; init; }
    public string SpamhausAsnDropLabel { get; init; } = "";
    public string CommunityFeedHits { get; init; } = "";
    public int IpsumScore { get; init; }
    public int RiskScore { get; init; } // 0..100
    public string RiskLabel { get; init; } = "LOW"; // "CRITICAL" | "HIGH" | "ELEVATED" | "LOW" | "PRIVATE"
    public string GeoSummary { get; init; } = "";
    public string SourcesHit { get; init; } = "";
}

public sealed record MitreTechniqueInfo(
    string TechniqueId,
    string Name,
    string Description,
    string Tactics,
    string Platforms,
    string Detection,
    string Mitigations);

public sealed record TrackingDbStatusItem(
    string Name,
    string Category,
    string Status,
    string RecordsOrSize,
    string Updated,
    string Path);

public sealed record CountryMeta(string Code, string Name, string Alpha3, string Capital, string CallingCode, string Currency);

/// <summary>
/// Unified offline Threat &amp; GeoIP Intelligence Engine powered by WLMM's "Tracking DB" directory:
///   • GeoLite2 City / ASN / Country + DB-IP City / ASN + IPinfo Lite + IP2Location DB11 / ASN (MMDB)
///   • IP2Proxy PX10 MMDB (VPN / Tor / Proxy / Hosting / Usage / Threat / FraudScore)
///   • Spamhaus DROP v4/v6 (sorted CIDR binary search)
///   • IPsum multi-blacklist threat feed (O(1) IPv4 uint score map)
///   • Tor Bulk Exit List (O(1) HashSet)
///   • MITRE ATT&amp;CK Enterprise STIX 2.1 KB (streaming parsed + cached index)
///   • Natural Earth ne_110m_admin_0_countries offline vector world map
///   • IP2Location country metadata &amp; 16x16 flag PNG directory
/// Zero external API calls, zero NuGet dependencies, microsecond lookups.
/// </summary>
public sealed partial class TrackingDbService : IDisposable
{
    private readonly string _cacheDir;
    private readonly object _loadLock = new();
    private bool _loaded;

    private MmdbReader? _geoLiteCity, _geoLiteAsn, _geoLiteCountry;
    private MmdbReader? _dbipCity, _dbipAsn;
    private MmdbReader? _ipinfoLite;
    private MmdbReader? _ip2LocCity, _ip2LocAsn, _ip2Proxy;

    private readonly List<(uint Start, uint End, string SblId)> _spamhausV4 = [];
    private readonly List<(UInt128 Start, UInt128 End, string SblId)> _spamhausV6 = [];
    private readonly List<(uint Start, uint End)> _fireHolV4 = [];
    private readonly Dictionary<uint, string> _c2IntelV4 = new();
    private readonly Dictionary<uint, byte> _ipsumV4 = new();
    private readonly Dictionary<uint, string> _maltrailScannerV4 = new();
    private readonly List<(uint Start, uint End, string Label)> _maltrailScannerCidrV4 = [];
    private readonly List<(uint Start, uint End, string Provider)> _maltrailWorstAsnV4 = [];
    private readonly HashSet<string> _hageziDomains = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _torExits = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<uint, string> _spamhausAsnDrop = new();
    private readonly HashSet<uint> _feodoC2V4 = new();
    private readonly HashSet<uint> _cinsArmyV4 = new();
    private readonly HashSet<uint> _etCompromisedV4 = new();
    private readonly List<(uint Start, uint End, string Label)> _dshieldV4 = [];
    private readonly HashSet<uint> _greenSnowV4 = new();
    private readonly HashSet<uint> _blocklistDeV4 = new();
    private readonly HashSet<string> _phishUrlhausDomains = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _sslblJa3 = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, CountryMeta> _countries = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, MitreTechniqueInfo> _mitre = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, IpEnrichment> _ipCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<TrackingDbStatusItem> _dbStatus = [];
    private readonly HashSet<string> _activeFilePaths = new(StringComparer.OrdinalIgnoreCase);

    // Real-time behavioral network intelligence trackers (bounded for low RAM)
    private readonly ConcurrentDictionary<string, List<DateTimeOffset>> _beaconTracker = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, (DateTimeOffset Ts, double Lat, double Lon, string City, string Country)> _userLastGeo = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, HashSet<string>> _userCountries = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, HashSet<int>> _portScanPorts = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _portScanWindow = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, int> _exfilCounter = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _exfilWindow = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, HashSet<string>> _credStuffIps = new(StringComparer.OrdinalIgnoreCase);

    public string TrackingDbRoot { get; private set; } = "";
    public string FlagsDir { get; private set; } = "";
    public List<WorldCountryShape> WorldShapes { get; private set; } = [];
    public bool IsLoaded => Volatile.Read(ref _loaded);
    public int LoadedMmdbCount { get; private set; }
    public int ThreatFeedCount =>
        _ipsumV4.Count + _spamhausV4.Count + _spamhausV6.Count + _spamhausAsnDrop.Count +
        _torExits.Count + _c2IntelV4.Count + _fireHolV4.Count + _hageziDomains.Count +
        _maltrailScannerV4.Count + _maltrailScannerCidrV4.Count + _maltrailWorstAsnV4.Count +
        _feodoC2V4.Count + _cinsArmyV4.Count + _etCompromisedV4.Count + _dshieldV4.Count +
        _greenSnowV4.Count + _blocklistDeV4.Count + _phishUrlhausDomains.Count + _sslblJa3.Count;
    public int MitreTechniqueCount => _mitre.Count;
    public event Action? Loaded;

    public TrackingDbService(string dataRoot)
    {
        _cacheDir = Path.Combine(dataRoot, "cache");
        Directory.CreateDirectory(_cacheDir);
        TrackingDbRoot = ResolveTrackingDbRoot();
    }

    public static string ResolveTrackingDbRoot()
    {
        var candidates = new List<string>(5)
        {
            Path.Combine(AppContext.BaseDirectory, "Tracking DB"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "WLMM", "Tracking DB"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WLMM", "Tracking DB"),
            Path.Combine(Environment.CurrentDirectory, "Tracking DB")
        };
        try
        {
            candidates.Insert(1, Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "Tracking DB")));
        }
        catch { }

        foreach (var c in candidates)
        {
            try
            {
                if (!string.IsNullOrWhiteSpace(c) && Directory.Exists(c)) return c;
            }
            catch { }
        }
        return "";
    }

    public void EnsureLoadedAsync()
    {
        if (IsLoaded) return;
        _ = Task.Run(LoadAll);
    }

    public void LoadAll()
    {
        lock (_loadLock)
        {
            if (_loaded) return;
            var root = TrackingDbRoot;
            if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root))
            {
                root = ResolveTrackingDbRoot();
                TrackingDbRoot = root;
            }
            if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root))
            {
                _dbStatus.Add(new("Tracking DB", "Root", "Missing", "0", "—", "Tracking DB folder not found"));
                _loaded = true;
                Loaded?.Invoke();
                return;
            }

            _dbStatus.Clear();
            int mmdbOk = 0;

            MmdbReader? TryOpenMmdb(string rel, string label, string cat)
            {
                var p = Path.Combine(root, rel);
                if (!File.Exists(p))
                {
                    _dbStatus.Add(new(label, cat, "Missing", "—", "—", rel));
                    return null;
                }
                try
                {
                    var r = new MmdbReader(p);
                    mmdbOk++;
                    var mb = $"{r.FileSizeBytes / (1024.0 * 1024.0):0.0} MB";
                    var built = r.BuildEpochUtc > DateTimeOffset.MinValue ? r.BuildEpochUtc.ToString("yyyy-MM-dd") : "—";
                    _activeFilePaths.Add(Path.GetFullPath(p));
                    _dbStatus.Add(new(label, cat, "Loaded", $"{mb} · {r.NodeCount:N0} nodes", built, rel));
                    return r;
                }
                catch (Exception ex)
                {
                    _dbStatus.Add(new(label, cat, "Error", ex.Message, "—", rel));
                    return null;
                }
            }

            // 1. Open all binary MMDBs via MemoryMappedFile (zero RAM bloat, instant open!)
            _geoLiteCity = TryOpenMmdb(@"MaxMind's GeoLite2\GeoLite2-City.mmdb", "GeoLite2 City", "GeoIP");
            _geoLiteAsn = TryOpenMmdb(@"MaxMind's GeoLite2\GeoLite2-ASN.mmdb", "GeoLite2 ASN", "ASN");
            _geoLiteCountry = TryOpenMmdb(@"MaxMind's GeoLite2\GeoLite2-Country.mmdb", "GeoLite2 Country", "GeoIP");
            _dbipCity = TryOpenMmdb(@"DB-IP\dbip-city-lite-2026-12.mmdb", "DB-IP City Lite", "GeoIP");
            _dbipAsn = TryOpenMmdb(@"DB-IP\dbip-asn-lite-2026-12.mmdb", "DB-IP ASN Lite", "ASN");
            _ipinfoLite = TryOpenMmdb(@"IPinfo Lite\ipinfo_lite.mmdb", "IPinfo Lite", "ASN/Geo");
            _ip2LocCity = TryOpenMmdb(@"IP2Location\IP2Location Lite\IP2LOCATION-LITE-DB11.MMDB", "IP2Location DB11", "GeoIP");
            _ip2LocAsn = TryOpenMmdb(@"IP2Location\IP2Location Lite ASN\IP2LOCATION-LITE-ASN.MMDB", "IP2Location ASN", "ASN");
            _ip2Proxy = TryOpenMmdb(@"IP2Location\IP2Proxy Lite\IP2PROXY-LITE-PX10.MMDB", "IP2Proxy PX10", "Proxy/VPN/Tor");
            LoadedMmdbCount = mmdbOk;

            // 2. Country metadata + 16x16 flag PNG directory
            LoadCountryMetadata(root);
            var flagCandidate = Path.Combine(root, @"IP2Location\Country Data & Visual\IP2LOCATION-COUNTRY-FLAGS-ALL-SIZES\16");
            if (Directory.Exists(flagCandidate))
            {
                FlagsDir = flagCandidate;
                _dbStatus.Add(new("IP2Location Flags", "Visual", "Ready", $"{Directory.GetFiles(flagCandidate, "*.png").Length} PNG flags", "—", flagCandidate));
            }

            // 3. Threat Intelligence Feeds (instant portable Brotli bundle FIRST, raw-file fallback otherwise!)
            var compiledFeeds = Path.Combine(root, TrackingDbBundle.CompiledFolderName, TrackingDbBundle.ThreatFeedsBundleName);
            if (!TryLoadCompiledFeeds(compiledFeeds))
            {
                LoadSpamhaus(root);
                LoadSpamhausAsnDrop(root);
                LoadIpsum(root);
                LoadTorExitList(root);
                LoadC2IntelFeeds(root);
                LoadFireHol(root);
                LoadHageziTif(root);
                LoadMaltrailIntel(root);
                LoadExtendedKeylessFeeds(root);
            }

            // 4. Offline Vector World Map (Natural Earth ne_110m_admin_0_countries.shp)
            var shpPath = Path.Combine(root, @"ne_110m_admin_0_countries\ne_110m_admin_0_countries.shp");
            if (File.Exists(shpPath))
            {
                try
                {
                    WorldShapes = WorldMapLoader.LoadShapefile(shpPath);
                    _dbStatus.Add(new("Natural Earth World Map", "Vector Map", "Loaded", $"{WorldShapes.Count} country polygons", "1:110m", @"ne_110m_admin_0_countries\ne_110m_admin_0_countries.shp"));
                }
                catch (Exception ex)
                {
                    _dbStatus.Add(new("Natural Earth World Map", "Vector Map", "Error", ex.Message, "—", shpPath));
                }
            }

            // 5. MITRE ATT&CK Enterprise (instant Brotli pack FIRST, STIX JSON fallback otherwise!)
            var compiledMitre = Path.Combine(root, TrackingDbBundle.CompiledFolderName, TrackingDbBundle.MitreBundleName);
            if (!TryLoadCompiledMitre(compiledMitre))
                LoadMitreEnterprise(root);

            _loaded = true;
            Loaded?.Invoke();
        }
    }

    public List<TrackingDbStatusItem> GetDatabaseStatuses()
    {
        lock (_loadLock) return _dbStatus.ToList();
    }

    private long _lastStorageScanTicks;
    private (long ActiveBytes, long UnusedBytes, List<(string RelPath, long Bytes)> LargestUnused)? _lastStorageScanResult;

    public (long ActiveBytes, long UnusedBytes, List<(string RelPath, long Bytes)> LargestUnused) AnalyzeTrackingDbStorage(bool forceRefresh = false)
    {
        var root = TrackingDbRoot;
        if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root))
            return (0, 0, []);

        var cached = _lastStorageScanResult;
        if (!forceRefresh && cached.HasValue && (Environment.TickCount64 - Interlocked.Read(ref _lastStorageScanTicks)) < 30_000)
            return cached.Value;

        var activePrefixes = new[]
        {
            @"IP2Location\Country Data & Visual\IP2LOCATION-COUNTRY-FLAGS-ALL-SIZES\64\",
            @"IP2Location\Country Data & Visual\IP2LOCATION-COUNTRY-FLAGS-ALL-SIZES\16\",
            @"ne_110m_admin_0_countries\",
            @"wlmm-compiled\", @"archives\",
            @"CISA-KEV\", @"CINS-Army\", @"EmergingThreats\", @"DShield\", @"GreenSnow\",
            @"BlocklistDE\", @"OpenPhish\", @"AbuseCH-", @"LOLRMM-", @"HijackLibs-", @"ThreatHunting-Keywords-",
            @"atomic-red-team-", @"awesome-lists-", @"DeepBlueCLI-", @"detection-rules-",
            @"EnableWindowsLogSettings-", @"Event-Forwarding-Guidance-", @"EVTX-ATTACK-SAMPLES-",
            @"evtx-baseline-", @"EVTX-ETW-Resources-", @"EVTX-to-MITRE-Attack-",
            @"hayabusa-rules-", @"LOLBAS-", @"LOLDrivers-", @"maltrail-",
            @"OSSEM-DD-", @"protections-artifacts-", @"Security-Datasets-", @"security_content-",
            @"sigma-", @"signature-base-", @"sysmon-modular-", @"ToolAnalysisResultSheet-",
            @"WELA-", @"Windows-auditing-baseline-", @"windows-event-forwarding-", @"Azure-Sentinel-"
        };

        var activeRelExact = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            @"IP2Location\Country Data & Visual\IP2LOCATION-COUNTRY-INFORMATION\IP2LOCATION-COUNTRY-INFORMATION.CSV",
            @"Spamhaus DROP\drop_v4.json",
            @"Spamhaus DROP\drop_v6.json",
            @"IPsum\ipsum.txt",
            @"torbulkexitlist",
            @"enterprise-attack.json",
            @"C2IntelFeeds\IPC2s-30day.csv",
            @"FireHOL\firehol_level1.netset",
            @"Hagezi-TIF\tif-onlydomains.txt"
        };

        var activeNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        lock (_loadLock)
        {
            foreach (var p in _activeFilePaths) activeNames.Add(p);
        }

        var rootFull = Path.GetFullPath(root).TrimEnd('\\');
        var rootPrefix = rootFull + "\\";
        var enumOpts = new EnumerationOptions
        {
            IgnoreInaccessible = true,
            RecurseSubdirectories = true,
            ReturnSpecialDirectories = false,
            AttributesToSkip = 0
        };

        long activeBytes = 0, unusedBytes = 0;
        var unusedBag = new ConcurrentBag<(string RelPath, long Bytes)>();

        // 1. Inspect root-level files directly (zero FileInfo allocations)
        try
        {
            var rootFileEnum = new System.IO.Enumeration.FileSystemEnumerable<(string Full, long Len)>(
                rootFull,
                (ref System.IO.Enumeration.FileSystemEntry entry) => (entry.ToFullPath(), entry.Length),
                new EnumerationOptions { IgnoreInaccessible = true, RecurseSubdirectories = false })
            {
                ShouldIncludePredicate = (ref System.IO.Enumeration.FileSystemEntry entry) => !entry.IsDirectory
            };
            foreach (var (full, len) in rootFileEnum)
            {
                var rel = full.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase) ? full[rootPrefix.Length..] : Path.GetRelativePath(rootFull, full);
                if (activeNames.Contains(full) || activeRelExact.Contains(rel)) activeBytes += len;
                else { unusedBytes += len; unusedBag.Add((rel, len)); }
            }
        }
        catch { }

        // 2. Scan top-level folders in parallel using FileSystemEnumerable (reads file size straight from directory entry — 10-20x faster!)
        string[] topDirs;
        try { topDirs = Directory.GetDirectories(rootFull); } catch { topDirs = []; }

        Parallel.ForEach(topDirs, dir =>
        {
            var dirName = Path.GetFileName(dir);
            bool wholeDirActive = activePrefixes.Any(pr =>
                dirName.StartsWith(pr.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase) &&
                !pr.StartsWith(@"IP2Location\", StringComparison.OrdinalIgnoreCase));

            long localActive = 0, localUnused = 0;
            try
            {
                var fe = new System.IO.Enumeration.FileSystemEnumerable<(string Full, long Len)>(
                    dir,
                    (ref System.IO.Enumeration.FileSystemEntry entry) => (entry.ToFullPath(), entry.Length),
                    enumOpts)
                {
                    ShouldIncludePredicate = (ref System.IO.Enumeration.FileSystemEntry entry) => !entry.IsDirectory
                };

                if (wholeDirActive)
                {
                    foreach (var (_, len) in fe) localActive += len;
                }
                else
                {
                    foreach (var (full, len) in fe)
                    {
                        var rel = full.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase) ? full[rootPrefix.Length..] : Path.GetRelativePath(rootFull, full);
                        bool isActive = activeNames.Contains(full) ||
                            activeRelExact.Contains(rel) ||
                            activePrefixes.Any(pr => rel.StartsWith(pr, StringComparison.OrdinalIgnoreCase));
                        if (isActive) localActive += len;
                        else { localUnused += len; unusedBag.Add((rel, len)); }
                    }
                }
            }
            catch { }

            if (localActive > 0) Interlocked.Add(ref activeBytes, localActive);
            if (localUnused > 0) Interlocked.Add(ref unusedBytes, localUnused);
        });

        var result = (activeBytes, unusedBytes, unusedBag.OrderByDescending(x => x.Bytes).Take(60).ToList());
        _lastStorageScanResult = result;
        Interlocked.Exchange(ref _lastStorageScanTicks, Environment.TickCount64);
        return result;
    }

    public MitreTechniqueInfo? LookupMitre(string? techniqueId)
    {
        if (string.IsNullOrWhiteSpace(techniqueId)) return null;
        return _mitre.TryGetValue(techniqueId.Trim(), out var info) ? info : null;
    }

    public CountryMeta? LookupCountry(string? iso2)
    {
        if (string.IsNullOrWhiteSpace(iso2)) return null;
        return _countries.TryGetValue(iso2.Trim(), out var m) ? m : null;
    }

    public string? GetFlagPngPath(string? iso2)
    {
        if (string.IsNullOrWhiteSpace(iso2) || string.IsNullOrWhiteSpace(FlagsDir)) return null;
        var clean = iso2.Trim().ToLowerInvariant();
        if (clean.Length != 2 || !char.IsAsciiLetter(clean[0]) || !char.IsAsciiLetter(clean[1])) return null;
        var p = Path.Combine(FlagsDir, clean + "_16.png");
        if (File.Exists(p)) return p;
        var pAlt = Path.Combine(FlagsDir, clean + ".png");
        return File.Exists(pAlt) ? pAlt : null;
    }

    public string? GetBestFlagPngPath(string? iso2, int preferredSize = 32)
    {
        if (string.IsNullOrWhiteSpace(iso2) || string.IsNullOrWhiteSpace(FlagsDir)) return null;
        var clean = iso2.Trim().ToLowerInvariant();
        if (clean.Length != 2 || !char.IsAsciiLetter(clean[0]) || !char.IsAsciiLetter(clean[1])) return null;

        var parent = Path.GetDirectoryName(FlagsDir);
        if (!string.IsNullOrEmpty(parent))
        {
            foreach (var sz in new[] { preferredSize, 64, 32, 16 }.Distinct())
            {
                var pSz = Path.Combine(parent, sz.ToString(), $"{clean}_{sz}.png");
                if (File.Exists(pSz)) return pSz;
            }
        }
        return GetFlagPngPath(iso2);
    }

    public IpEnrichment Lookup(string? ipText)
    {
        if (string.IsNullOrWhiteSpace(ipText))
            return PrivateResult("", "Empty");

        var clean = ipText.Trim().Trim('[', ']');
        // Strip port suffix if IPv4:port
        var colonIdx = clean.LastIndexOf(':');
        if (colonIdx > 0 && clean.IndexOf(':') == colonIdx && clean.Contains('.'))
            clean = clean[..colonIdx];

        if (_ipCache.TryGetValue(clean, out var cached))
            return cached;

        if (!IPAddress.TryParse(clean, out var addr))
            return PrivateResult(clean, "Invalid");

        if (addr.AddressFamily == AddressFamily.InterNetworkV6 && addr.IsIPv4MappedToIPv6)
            addr = addr.MapToIPv4();

        if (!IsPublicRoutable(addr))
        {
            var priv = PrivateResult(addr.ToString(), ClassifyPrivateRange(addr));
            CachePut(clean, priv);
            return priv;
        }

        string countryCode = "", countryName = "", continent = "", region = "", city = "", postal = "", tz = "";
        double? lat = null, lon = null;
        string asn = "", asnOrg = "", asnDomain = "";
        string proxyType = "", usageType = "", threatType = "", provider = "";
        int fraudScore = 0;
        bool isProxy = false;
        var sources = new List<string>(6);

        // 1. GeoLite2 City (primary)
        if (_geoLiteCity?.Find(addr) is { } glc)
        {
            sources.Add("GeoLite2-City");
            if (GetMap(glc, "country") is { } co)
            {
                countryCode = GetStr(co, "iso_code");
                countryName = GetLocalizedEn(co, "names");
            }
            if (GetMap(glc, "continent") is { } ct) continent = GetStr(ct, "code");
            if (glc.TryGetValue("subdivisions", out var subs) && subs is List<object?> sl && sl.Count > 0 && sl[0] is Dictionary<string, object?> s0)
                region = GetLocalizedEn(s0, "names");
            if (GetMap(glc, "city") is { } cy) city = GetLocalizedEn(cy, "names");
            if (GetMap(glc, "postal") is { } po) postal = GetStr(po, "code");
            if (GetMap(glc, "location") is { } loc)
            {
                lat = GetDouble(loc, "latitude");
                lon = GetDouble(loc, "longitude");
                tz = GetStr(loc, "time_zone");
            }
        }

        // 2. DB-IP City fallback — ONLY merge city/region/coords when country matches (prevents cross-DB mismatches like "Andorra la Vella, BG"!)
        if ((string.IsNullOrEmpty(city) || !lat.HasValue || string.IsNullOrEmpty(countryCode)) && _dbipCity?.Find(addr) is { } dbc)
        {
            var dbCc = GetMap(dbc, "country") is { } dbCo ? GetStr(dbCo, "iso_code") : "";
            bool sameCountry = string.IsNullOrEmpty(countryCode) || string.IsNullOrEmpty(dbCc) || dbCc.Equals(countryCode, StringComparison.OrdinalIgnoreCase);
            if (sameCountry)
            {
                sources.Add("DB-IP");
                if (string.IsNullOrEmpty(countryCode) && !string.IsNullOrEmpty(dbCc))
                {
                    countryCode = dbCc;
                    if (string.IsNullOrEmpty(countryName) && GetMap(dbc, "country") is { } co2) countryName = GetLocalizedEn(co2, "names");
                }
                if (string.IsNullOrEmpty(region) && dbc.TryGetValue("subdivisions", out var subs) && subs is List<object?> sl && sl.Count > 0 && sl[0] is Dictionary<string, object?> s0)
                    region = GetLocalizedEn(s0, "names");
                if (string.IsNullOrEmpty(city) && GetMap(dbc, "city") is { } cy) city = GetLocalizedEn(cy, "names");
                if (!lat.HasValue && GetMap(dbc, "location") is { } loc)
                {
                    lat = GetDouble(loc, "latitude");
                    lon = GetDouble(loc, "longitude");
                    if (string.IsNullOrEmpty(tz)) tz = GetStr(loc, "time_zone");
                }
            }
        }

        // 3. IP2Location DB11 fallback (same country-consistency guard!)
        if ((string.IsNullOrEmpty(city) || !lat.HasValue || string.IsNullOrEmpty(countryCode)) && _ip2LocCity?.Find(addr) is { } i2c)
        {
            var i2Cc = CleanDash(GetStr(i2c, "country_code"));
            bool sameCountry = string.IsNullOrEmpty(countryCode) || string.IsNullOrEmpty(i2Cc) || i2Cc.Equals(countryCode, StringComparison.OrdinalIgnoreCase);
            if (sameCountry)
            {
                sources.Add("IP2Loc-DB11");
                if (string.IsNullOrEmpty(countryCode)) countryCode = i2Cc;
                if (string.IsNullOrEmpty(countryName)) countryName = CleanDash(GetStr(i2c, "country_name"));
                if (string.IsNullOrEmpty(region)) region = CleanDash(GetStr(i2c, "region_name"));
                if (string.IsNullOrEmpty(city)) city = CleanDash(GetStr(i2c, "city_name"));
                if (string.IsNullOrEmpty(postal)) postal = CleanDash(GetStr(i2c, "zip_code"));
                if (string.IsNullOrEmpty(tz)) tz = CleanDash(GetStr(i2c, "time_zone"));
                if (!lat.HasValue) lat = GetDouble(i2c, "latitude");
                if (!lon.HasValue) lon = GetDouble(i2c, "longitude");
            }
        }

        // 4. GeoLite2 Country last resort
        if (string.IsNullOrEmpty(countryCode) && _geoLiteCountry?.Find(addr) is { } glco && GetMap(glco, "country") is { } c0)
        {
            sources.Add("GeoLite2-Country");
            countryCode = GetStr(c0, "iso_code");
            if (string.IsNullOrEmpty(countryName)) countryName = GetLocalizedEn(c0, "names");
        }

        // 5. ASN / ISP enrichment (GeoLite2-ASN -> DB-IP ASN -> IPinfo Lite -> IP2Location ASN)
        if (_geoLiteAsn?.Find(addr) is { } gla)
        {
            sources.Add("GeoLite2-ASN");
            var n = GetStr(gla, "autonomous_system_number");
            if (!string.IsNullOrEmpty(n)) asn = n.StartsWith("AS", StringComparison.OrdinalIgnoreCase) ? n : "AS" + n;
            asnOrg = GetStr(gla, "autonomous_system_organization");
        }
        if ((string.IsNullOrEmpty(asn) || string.IsNullOrEmpty(asnOrg)) && _dbipAsn?.Find(addr) is { } dba)
        {
            sources.Add("DB-IP-ASN");
            var n = GetStr(dba, "autonomous_system_number");
            if (string.IsNullOrEmpty(asn) && !string.IsNullOrEmpty(n)) asn = n.StartsWith("AS", StringComparison.OrdinalIgnoreCase) ? n : "AS" + n;
            if (string.IsNullOrEmpty(asnOrg)) asnOrg = GetStr(dba, "autonomous_system_organization");
        }
        if (_ipinfoLite?.Find(addr) is { } ipi)
        {
            sources.Add("IPinfo");
            if (string.IsNullOrEmpty(countryCode)) countryCode = CleanDash(GetStr(ipi, "country_code"));
            if (string.IsNullOrEmpty(countryName)) countryName = CleanDash(GetStr(ipi, "country"));
            if (string.IsNullOrEmpty(continent)) continent = CleanDash(GetStr(ipi, "continent_code"));
            if (string.IsNullOrEmpty(asn)) asn = CleanDash(GetStr(ipi, "asn"));
            if (string.IsNullOrEmpty(asnOrg)) asnOrg = CleanDash(GetStr(ipi, "as_name"));
            if (string.IsNullOrEmpty(asnDomain)) asnDomain = CleanDash(GetStr(ipi, "as_domain"));
        }
        if ((string.IsNullOrEmpty(asn) || string.IsNullOrEmpty(asnOrg)) && _ip2LocAsn?.Find(addr) is { } i2a)
        {
            sources.Add("IP2Loc-ASN");
            var n = CleanDash(GetStr(i2a, "asn"));
            if (string.IsNullOrEmpty(asn) && !string.IsNullOrEmpty(n)) asn = n.StartsWith("AS", StringComparison.OrdinalIgnoreCase) ? n : "AS" + n;
            if (string.IsNullOrEmpty(asnOrg)) asnOrg = CleanDash(GetStr(i2a, "as"));
            if (string.IsNullOrEmpty(asnDomain)) asnDomain = CleanDash(GetStr(i2a, "domain"));
        }

        // 6. IP2Proxy PX10 (supports BOTH legacy proxy_type/is_proxy AND modern boolean schema is_anonymous/is_tor_exit_node/etc.!)
        if (_ip2Proxy?.Find(addr) is { } px)
        {
            static bool IsTrue(Dictionary<string, object?> m, string k)
                => m.TryGetValue(k, out var v) && v is true or "1" or "2" or (uint)1 or (uint)2 or 1 or 2;

            proxyType = CleanDash(GetStr(px, "proxy_type"));
            usageType = CleanDash(GetStr(px, "usage_type"));
            threatType = CleanDash(GetStr(px, "threat"));
            provider = CleanDash(GetStr(px, "provider"));
            if (int.TryParse(GetStr(px, "fraud_score"), out var fs)) fraudScore = fs;

            var pxTor = IsTrue(px, "is_tor_exit_node");
            var pxVpn = IsTrue(px, "is_anonymous_vpn") || IsTrue(px, "is_vpn");
            var pxPub = IsTrue(px, "is_public_proxy");
            var pxWeb = IsTrue(px, "is_web_proxy");
            var pxRes = IsTrue(px, "is_residential_proxy");
            var pxDch = IsTrue(px, "is_hosting_provider") || IsTrue(px, "is_data_center");
            var pxAnon = IsTrue(px, "is_anonymous");

            if (string.IsNullOrEmpty(proxyType))
            {
                if (pxTor) proxyType = "TOR";
                else if (pxVpn) proxyType = "VPN";
                else if (pxPub) proxyType = "PUB";
                else if (pxWeb) proxyType = "WEB";
                else if (pxRes) proxyType = "RES";
                else if (pxDch) proxyType = "DCH";
                else if (pxAnon) proxyType = "ANON";
            }

            isProxy = pxTor || pxVpn || pxPub || pxWeb || pxRes || pxDch || pxAnon ||
                      (!string.IsNullOrEmpty(proxyType) && proxyType != "-") ||
                      IsTrue(px, "is_proxy");
            if (isProxy || !string.IsNullOrEmpty(threatType) || fraudScore > 0) sources.Add("IP2Proxy-PX10");
            if (string.IsNullOrEmpty(asnOrg)) asnOrg = CleanDash(GetStr(px, "isp"));
            if (string.IsNullOrEmpty(countryCode)) countryCode = CleanDash(GetStr(px, "country_code"));
        }

        // 7. Country Metadata dictionary enrichment
        var capital = "";
        if (!string.IsNullOrEmpty(countryCode) && _countries.TryGetValue(countryCode, out var cm))
        {
            if (string.IsNullOrEmpty(countryName)) countryName = cm.Name;
            capital = cm.Capital;
        }

        // 8. Active Threat Intel Feeds: Tor Bulk Exit List + IPsum + Spamhaus DROP!
        var addrStr = addr.ToString();
        bool isTor = _torExits.Contains(addrStr) || string.Equals(proxyType, "TOR", StringComparison.OrdinalIgnoreCase);
        if (isTor) sources.Add("TorExit");

        int ipsum = 0;
        string sbl = "";
        string c2Label = "";
        bool isFireHol = false;
        string maltrailScanner = "";
        string maltrailWorstAsn = "";
        bool isFeodo = false;
        var commHits = new List<string>(5);
        string asnDropLabel = LookupSpamhausAsnDrop(asn);
        if (addr.AddressFamily == AddressFamily.InterNetwork)
        {
            uint v4 = ToUInt32BE(addr);
            if (_ipsumV4.TryGetValue(v4, out var sc))
            {
                ipsum = sc;
                sources.Add($"IPsum({sc})");
            }
            if (_c2IntelV4.TryGetValue(v4, out var c2))
            {
                c2Label = c2;
                sources.Add($"C2Intel({c2})");
            }
            if (_feodoC2V4.Contains(v4))
            {
                isFeodo = true;
                sources.Add("Feodo-C2");
            }
            sbl = LookupSpamhausV4(v4);
            isFireHol = LookupFireHolV4(v4);
            if (_maltrailScannerV4.TryGetValue(v4, out var msc))
                maltrailScanner = msc;
            else
                maltrailScanner = LookupLabeledCidrV4(_maltrailScannerCidrV4, v4);
            maltrailWorstAsn = LookupLabeledCidrV4(_maltrailWorstAsnV4, v4);

            if (_cinsArmyV4.Contains(v4)) { commHits.Add("CINS-Army"); sources.Add("CINS-Army"); }
            if (_etCompromisedV4.Contains(v4)) { commHits.Add("ET-Compromised"); sources.Add("ET-Compromised"); }
            var ds = LookupLabeledCidrV4(_dshieldV4, v4);
            if (!string.IsNullOrEmpty(ds)) { commHits.Add($"DShield({ds})"); sources.Add($"DShield({ds})"); }
            if (_greenSnowV4.Contains(v4)) { commHits.Add("GreenSnow"); sources.Add("GreenSnow"); }
            if (_blocklistDeV4.Contains(v4)) { commHits.Add("Blocklist.de"); sources.Add("Blocklist.de"); }
        }
        else
        {
            sbl = LookupSpamhausV6(ToUInt128BE(addr));
        }
        var commHitStr = string.Join(", ", commHits);
        if (!string.IsNullOrEmpty(sbl)) sources.Add($"Spamhaus({sbl})");
        if (!string.IsNullOrEmpty(asnDropLabel)) sources.Add($"ASN-DROP({asnDropLabel})");
        if (isFireHol) sources.Add("FireHOL-L1");
        if (!string.IsNullOrEmpty(maltrailScanner)) sources.Add($"MaltrailScanner({maltrailScanner})");
        if (!string.IsNullOrEmpty(maltrailWorstAsn)) sources.Add($"MaltrailWorstASN({maltrailWorstAsn})");

        bool isHosting = string.Equals(proxyType, "DCH", StringComparison.OrdinalIgnoreCase) ||
                         usageType.Contains("DCH", StringComparison.OrdinalIgnoreCase) ||
                         usageType.Contains("WEB", StringComparison.OrdinalIgnoreCase);
        bool isProxyOrVpn = isProxy && !isHosting && !isTor;

        // 9. Composite IP Risk Score (0..100)
        int risk = 0;
        if (isFeodo) risk += 92;
        if (!string.IsNullOrEmpty(c2Label)) risk += 85;
        if (!string.IsNullOrEmpty(sbl)) risk += 75;
        if (!string.IsNullOrEmpty(asnDropLabel)) risk += 62;
        if (isFireHol) risk += 65;
        if (commHits.Count >= 2) risk += 62;
        else if (commHits.Count == 1) risk += 46;
        if (ipsum >= 6) risk += 75;
        else if (ipsum >= 4) risk += 58;
        else if (ipsum >= 2) risk += 38;
        else if (ipsum == 1) risk += 18;
        if (isTor) risk += 52;
        if (!string.IsNullOrEmpty(maltrailScanner)) risk += 32;
        if (!string.IsNullOrEmpty(maltrailWorstAsn)) risk += 15;
        if (proxyType is "PUB" or "WEB") risk += 36;
        else if (proxyType is "VPN" or "RES") risk += 22;
        else if (isHosting) risk += 12;
        if (!string.IsNullOrEmpty(threatType)) risk += 35;
        if (fraudScore > 0) risk = Math.Max(risk, Math.Min(95, fraudScore));
        risk = Math.Clamp(risk, 0, 100);

        var riskLabel = risk >= 70 ? "CRITICAL" : risk >= 45 ? "HIGH" : risk >= 20 ? "ELEVATED" : "LOW";

        var parts = new List<string>(3);
        if (!string.IsNullOrEmpty(city)) parts.Add(city);
        if (!string.IsNullOrEmpty(countryCode)) parts.Add(countryCode);
        else if (!string.IsNullOrEmpty(countryName)) parts.Add(countryName);
        var geoSummary = parts.Count > 0 ? string.Join(", ", parts) : "Unknown Location";
        if (!string.IsNullOrEmpty(asn)) geoSummary += $" ({asn})";
        if (isFeodo) geoSummary += " [Feodo-C2]";
        else if (!string.IsNullOrEmpty(c2Label)) geoSummary += $" [C2:{c2Label}]";
        else if (!string.IsNullOrEmpty(sbl)) geoSummary += $" [DROP:{sbl}]";
        else if (!string.IsNullOrEmpty(asnDropLabel)) geoSummary += $" [ASN-DROP]";
        else if (isFireHol) geoSummary += " [FireHOL]";
        else if (commHits.Count > 0) geoSummary += $" [{commHits[0]}]";
        else if (isTor) geoSummary += " [TOR]";
        else if (ipsum >= 2) geoSummary += $" [IPsum:{ipsum}]";
        else if (!string.IsNullOrEmpty(maltrailScanner)) geoSummary += " [Scanner]";
        else if (!string.IsNullOrEmpty(proxyType) && proxyType is not ("DCH" or "SES")) geoSummary += $" [{proxyType}]";

        var result = new IpEnrichment
        {
            Ip = addrStr,
            IsPublic = true,
            CountryCode = countryCode.ToUpperInvariant(),
            CountryName = countryName,
            Continent = continent,
            Region = region,
            City = city,
            PostalCode = postal,
            TimeZone = tz,
            Capital = capital,
            Latitude = lat,
            Longitude = lon,
            Asn = asn,
            AsnOrg = asnOrg,
            AsnDomain = asnDomain,
            ProxyType = proxyType,
            UsageType = usageType,
            ThreatType = threatType,
            Provider = provider,
            FraudScore = fraudScore,
            IsTor = isTor,
            IsProxyOrVpn = isProxyOrVpn,
            IsHosting = isHosting,
            SpamhausSblId = sbl,
            C2FeedLabel = c2Label,
            IsFireHol = isFireHol,
            MaltrailScannerLabel = maltrailScanner,
            MaltrailWorstAsn = maltrailWorstAsn,
            IsFeodoC2 = isFeodo,
            SpamhausAsnDropLabel = asnDropLabel,
            CommunityFeedHits = commHitStr,
            IpsumScore = ipsum,
            RiskScore = risk,
            RiskLabel = riskLabel,
            GeoSummary = geoSummary,
            SourcesHit = string.Join(", ", sources)
        };
        CachePut(clean, result);
        return result;
    }

    // ─── Behavioral Network Intelligence Trackers (Beaconing, Impossible Travel, Port Scan, Exfil) ───

    public (bool IsBeaconing, double AvgSec, double Cv) TrackBeacon(string sourceKey, string destIp, DateTimeOffset ts)
    {
        if (_beaconTracker.Count > 4096) _beaconTracker.Clear();
        var key = $"{sourceKey}|{destIp}";
        var list = _beaconTracker.GetOrAdd(key, _ => []);
        lock (list)
        {
            list.Add(ts);
            if (list.Count > 14) list.RemoveRange(0, list.Count - 14);
            if (list.Count < 6) return (false, 0, 0);

            var gaps = new List<double>(list.Count - 1);
            for (int i = 1; i < list.Count; i++)
            {
                var dt = (list[i] - list[i - 1]).TotalSeconds;
                if (dt >= 2.0 && dt <= 3600.0) gaps.Add(dt);
            }
            if (gaps.Count < 5) return (false, 0, 0);
            double mean = gaps.Average();
            if (mean < 5.0) return (false, mean, 1.0);
            double var = gaps.Sum(g => (g - mean) * (g - mean)) / gaps.Count;
            double cv = Math.Sqrt(var) / mean;
            if (cv < 0.22)
            {
                list.Clear();
                return (true, mean, cv);
            }
            return (false, mean, cv);
        }
    }

    public (bool Impossible, bool NewCountry, double Km, double Kmh, string PrevLocation) TrackUserGeo(string user, IpEnrichment geo, DateTimeOffset ts)
    {
        if (string.IsNullOrWhiteSpace(user) || !geo.IsPublic || !geo.Latitude.HasValue || !geo.Longitude.HasValue)
            return (false, false, 0, 0, "");
        if (user is "-" or "SYSTEM" or "LOCAL SERVICE" or "NETWORK SERVICE")
            return (false, false, 0, 0, "");

        bool isNewCountry = false;
        if (!string.IsNullOrEmpty(geo.CountryCode))
        {
            if (_userCountries.Count > 2048) _userCountries.Clear();
            var set = _userCountries.GetOrAdd(user, _ => new HashSet<string>(StringComparer.OrdinalIgnoreCase));
            lock (set)
            {
                if (set.Count > 0 && !set.Contains(geo.CountryCode)) isNewCountry = true;
                set.Add(geo.CountryCode);
            }
        }

        if (_userLastGeo.Count > 2048) _userLastGeo.Clear();
        var curLoc = string.IsNullOrEmpty(geo.City) ? geo.CountryCode : $"{geo.City}, {geo.CountryCode}";
        if (_userLastGeo.TryGetValue(user, out var prev))
        {
            var km = HaversineKm(prev.Lat, prev.Lon, geo.Latitude.Value, geo.Longitude.Value);
            var hrs = Math.Abs((ts - prev.Ts).TotalHours);
            _userLastGeo[user] = (ts, geo.Latitude.Value, geo.Longitude.Value, geo.City, geo.CountryCode);
            if (km >= 250 && hrs > 0.01 && hrs <= 24.0)
            {
                var speed = km / hrs;
                if (speed >= 900.0)
                    return (true, isNewCountry, km, speed, $"{prev.City}, {prev.Country}".Trim(',', ' '));
            }
            return (false, isNewCountry, km, 0, $"{prev.City}, {prev.Country}".Trim(',', ' '));
        }

        _userLastGeo[user] = (ts, geo.Latitude.Value, geo.Longitude.Value, geo.City, geo.CountryCode);
        return (false, false, 0, 0, "");
    }

    public bool TrackPortScan(string ip, int port, DateTimeOffset ts)
    {
        if (port <= 0) return false;
        if (_portScanPorts.Count > 4096) { _portScanPorts.Clear(); _portScanWindow.Clear(); }
        if (!_portScanWindow.TryGetValue(ip, out var win) || (ts - win).TotalSeconds > 60)
        {
            _portScanWindow[ip] = ts;
            _portScanPorts[ip] = new HashSet<int> { port };
            return false;
        }
        var set = _portScanPorts.GetOrAdd(ip, _ => []);
        lock (set)
        {
            set.Add(port);
            if (set.Count >= 10)
            {
                set.Clear();
                return true;
            }
        }
        return false;
    }

    public bool TrackOutboundBurst(string destIp, DateTimeOffset ts)
    {
        if (_exfilCounter.Count > 4096) { _exfilCounter.Clear(); _exfilWindow.Clear(); }
        if (!_exfilWindow.TryGetValue(destIp, out var win) || (ts - win).TotalSeconds > 60)
        {
            _exfilWindow[destIp] = ts;
            _exfilCounter[destIp] = 1;
            return false;
        }
        var c = _exfilCounter.AddOrUpdate(destIp, 1, (_, v) => v + 1);
        if (c >= 40)
        {
            _exfilCounter[destIp] = 0;
            return true;
        }
        return false;
    }

    public bool TrackCredentialStuffing(string user, string srcIp)
    {
        if (string.IsNullOrWhiteSpace(user) || string.IsNullOrWhiteSpace(srcIp)) return false;
        if (_credStuffIps.Count > 2048) _credStuffIps.Clear();
        var set = _credStuffIps.GetOrAdd(user, _ => new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        lock (set)
        {
            set.Add(srcIp);
            if (set.Count >= 4)
            {
                set.Clear();
                return true;
            }
        }
        return false;
    }

    public static double HaversineKm(double lat1, double lon1, double lat2, double lon2)
    {
        const double R = 6371.0;
        double dLat = (lat2 - lat1) * Math.PI / 180.0;
        double dLon = (lon2 - lon1) * Math.PI / 180.0;
        double a = Math.Sin(dLat / 2) * Math.Sin(dLat / 2) +
                   Math.Cos(lat1 * Math.PI / 180.0) * Math.Cos(lat2 * Math.PI / 180.0) *
                   Math.Sin(dLon / 2) * Math.Sin(dLon / 2);
        return R * 2.0 * Math.Atan2(Math.Sqrt(a), Math.Sqrt(1.0 - a));
    }

    // ─── Feed & Knowledge Base Loaders ────────────────────────────────────────────────────────────

    private void LoadCountryMetadata(string root)
    {
        var p = Path.Combine(root, @"IP2Location\Country Data & Visual\IP2LOCATION-COUNTRY-INFORMATION\IP2LOCATION-COUNTRY-INFORMATION.CSV");
        if (!File.Exists(p)) return;
        try
        {
            int count = 0;
            foreach (var raw in File.ReadLines(p).Skip(1))
            {
                var cols = ParseCsvRow(raw);
                if (cols.Count < 12) continue;
                var iso = cols[0].Trim();
                if (iso.Length != 2) continue;
                _countries[iso] = new CountryMeta(iso, cols[1], cols[3], cols[5], cols[9], cols[10]);
                count++;
            }
            _dbStatus.Add(new("IP2Location Countries", "Metadata", "Loaded", $"{count} countries", "—", @"IP2Location\Country Data & Visual\IP2LOCATION-COUNTRY-INFORMATION.CSV"));
        }
        catch (Exception ex) { _dbStatus.Add(new("IP2Location Countries", "Metadata", "Error", ex.Message, "—", p)); }
    }

    private void LoadSpamhaus(string root)
    {
        var v4Path = Path.Combine(root, @"Spamhaus DROP\drop_v4.json");
        var v6Path = Path.Combine(root, @"Spamhaus DROP\drop_v6.json");
        int c4 = 0, c6 = 0;

        if (File.Exists(v4Path))
        {
            foreach (var line in File.ReadLines(v4Path))
            {
                if (string.IsNullOrWhiteSpace(line) || !line.Contains("cidr")) continue;
                try
                {
                    using var doc = JsonDocument.Parse(line);
                    var cidr = doc.RootElement.GetProperty("cidr").GetString() ?? "";
                    var sbl = doc.RootElement.TryGetProperty("sblid", out var sEl) ? sEl.GetString() ?? "DROP" : "DROP";
                    if (TryParseCidrV4(cidr, out uint start, out uint end))
                    {
                        _spamhausV4.Add((start, end, sbl));
                        c4++;
                    }
                }
                catch { }
            }
            _spamhausV4.Sort((a, b) => a.Start.CompareTo(b.Start));
        }

        if (File.Exists(v6Path))
        {
            foreach (var line in File.ReadLines(v6Path))
            {
                if (string.IsNullOrWhiteSpace(line) || !line.Contains("cidr")) continue;
                try
                {
                    using var doc = JsonDocument.Parse(line);
                    var cidr = doc.RootElement.GetProperty("cidr").GetString() ?? "";
                    var sbl = doc.RootElement.TryGetProperty("sblid", out var sEl) ? sEl.GetString() ?? "DROP6" : "DROP6";
                    if (TryParseCidrV6(cidr, out var start, out var end))
                    {
                        _spamhausV6.Add((start, end, sbl));
                        c6++;
                    }
                }
                catch { }
            }
            _spamhausV6.Sort((a, b) => a.Start.CompareTo(b.Start));
        }

        _dbStatus.Add(new("Spamhaus DROP (v4/v6)", "Threat Feed", (c4 + c6 > 0) ? "Loaded" : "Missing",
            $"{c4:N0} IPv4 + {c6:N0} IPv6 CIDRs",
            File.Exists(v4Path) ? File.GetLastWriteTimeUtc(v4Path).ToString("yyyy-MM-dd") : "—",
            @"Spamhaus DROP\drop_v4.json & drop_v6.json"));
    }

    private void LoadIpsum(string root)
    {
        var p = Path.Combine(root, @"IPsum\ipsum.txt");
        if (!File.Exists(p)) { _dbStatus.Add(new("IPsum Threat Feed", "Threat Feed", "Missing", "—", "—", p)); return; }
        try
        {
            string updated = File.GetLastWriteTimeUtc(p).ToString("yyyy-MM-dd");
            foreach (var line in File.ReadLines(p))
            {
                if (line.Length == 0) continue;
                if (line[0] == '#')
                {
                    if (line.Contains("Last update:", StringComparison.OrdinalIgnoreCase))
                        updated = line[(line.IndexOf(':') + 1)..].Trim();
                    continue;
                }
                var tab = line.IndexOf('\t');
                if (tab <= 0) tab = line.IndexOf(' ');
                if (tab <= 0) continue;
                if (IPAddress.TryParse(line.AsSpan(0, tab).Trim(), out var ip) &&
                    ip.AddressFamily == AddressFamily.InterNetwork &&
                    int.TryParse(line.AsSpan(tab + 1).Trim(), out var score))
                {
                    _ipsumV4[ToUInt32BE(ip)] = (byte)Math.Clamp(score, 1, 255);
                }
            }
            _dbStatus.Add(new("IPsum Malicious IPs", "Threat Feed", "Loaded", $"{_ipsumV4.Count:N0} malicious IPv4s", updated, @"IPsum\ipsum.txt"));
        }
        catch (Exception ex) { _dbStatus.Add(new("IPsum Threat Feed", "Threat Feed", "Error", ex.Message, "—", p)); }
    }

    private void LoadTorExitList(string root)
    {
        var p = Path.Combine(root, "torbulkexitlist");
        if (!File.Exists(p)) { _dbStatus.Add(new("Tor Bulk Exit List", "Threat Feed", "Missing", "—", "—", p)); return; }
        try
        {
            foreach (var line in File.ReadLines(p))
            {
                var t = line.Trim();
                if (t.Length == 0 || t[0] == '#') continue;
                if (IPAddress.TryParse(t, out var ip)) _torExits.Add(ip.ToString());
            }
            _dbStatus.Add(new("Tor Bulk Exit List", "Threat Feed", "Loaded", $"{_torExits.Count:N0} active exit nodes",
                File.GetLastWriteTimeUtc(p).ToString("yyyy-MM-dd"), "torbulkexitlist"));
        }
        catch (Exception ex) { _dbStatus.Add(new("Tor Bulk Exit List", "Threat Feed", "Error", ex.Message, "—", p)); }
    }

    private void LoadC2IntelFeeds(string root)
    {
        var p = Path.Combine(root, @"C2IntelFeeds\IPC2s-30day.csv");
        if (!File.Exists(p)) { _dbStatus.Add(new("C2IntelFeeds (30-day)", "Threat Feed", "Missing", "—", "—", p)); return; }
        try
        {
            foreach (var raw in File.ReadLines(p).Skip(1))
            {
                if (string.IsNullOrWhiteSpace(raw) || raw[0] == '#') continue;
                var comma = raw.IndexOf(',');
                if (comma <= 0) continue;
                var ipPart = raw[..comma].Trim().Trim('"');
                var label = raw[(comma + 1)..].Trim().Trim('"');
                if (IPAddress.TryParse(ipPart, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
                    _c2IntelV4[ToUInt32BE(ip)] = string.IsNullOrWhiteSpace(label) ? "C2" : (label.Length > 36 ? label[..36] : label);
            }
            _dbStatus.Add(new("C2IntelFeeds (30-day)", "Threat Feed", "Loaded", $"{_c2IntelV4.Count:N0} active C2 IPs",
                File.GetLastWriteTimeUtc(p).ToString("yyyy-MM-dd"), @"C2IntelFeeds\IPC2s-30day.csv"));
        }
        catch (Exception ex) { _dbStatus.Add(new("C2IntelFeeds (30-day)", "Threat Feed", "Error", ex.Message, "—", p)); }
    }

    private void LoadFireHol(string root)
    {
        var p = Path.Combine(root, @"FireHOL\firehol_level1.netset");
        if (!File.Exists(p)) { _dbStatus.Add(new("FireHOL Level 1", "Threat Feed", "Missing", "—", "—", p)); return; }
        try
        {
            foreach (var raw in File.ReadLines(p))
            {
                var t = raw.Trim();
                if (t.Length == 0 || t[0] == '#') continue;
                if (!t.Contains('/')) t += "/32";
                if (TryParseCidrV4(t, out uint start, out uint end))
                    _fireHolV4.Add((start, end));
            }
            _fireHolV4.Sort((a, b) => a.Start.CompareTo(b.Start));
            _dbStatus.Add(new("FireHOL Level 1", "Threat Feed", "Loaded", $"{_fireHolV4.Count:N0} hostile CIDRs",
                File.GetLastWriteTimeUtc(p).ToString("yyyy-MM-dd"), @"FireHOL\firehol_level1.netset"));
        }
        catch (Exception ex) { _dbStatus.Add(new("FireHOL Level 1", "Threat Feed", "Error", ex.Message, "—", p)); }
    }

    private void LoadHageziTif(string root)
    {
        var p = Path.Combine(root, @"Hagezi-TIF\tif-onlydomains.txt");
        if (!File.Exists(p)) { _dbStatus.Add(new("Hagezi TIF Domains", "Threat Feed", "Missing", "—", "—", p)); return; }
        try
        {
            foreach (var raw in File.ReadLines(p))
            {
                var t = raw.Trim();
                if (t.Length < 4 || t[0] == '#' || t[0] == '!') continue;
                if (t.StartsWith("*.", StringComparison.Ordinal)) t = t[2..];
                if (t.Contains('.')) _hageziDomains.Add(t.ToLowerInvariant());
            }
            _dbStatus.Add(new("Hagezi TIF Domains", "Threat Feed", "Loaded", $"{_hageziDomains.Count:N0} malicious domains",
                File.GetLastWriteTimeUtc(p).ToString("yyyy-MM-dd"), @"Hagezi-TIF\tif-onlydomains.txt"));
        }
        catch (Exception ex) { _dbStatus.Add(new("Hagezi TIF Domains", "Threat Feed", "Error", ex.Message, "—", p)); }
    }

    private void LoadMaltrailIntel(string root)
    {
        var dir = Directory.EnumerateDirectories(root)
            .FirstOrDefault(d => Path.GetFileName(d).StartsWith("maltrail-", StringComparison.OrdinalIgnoreCase));
        if (dir is null) { _dbStatus.Add(new("Maltrail Mass Scanners", "Threat Feed", "Missing", "—", "—", @"maltrail-master\data")); return; }

        var dataDir = Path.Combine(dir, "data");
        var scFile = Path.Combine(dataDir, "mass_scanner.txt");
        if (File.Exists(scFile))
        {
            try
            {
                foreach (var raw in File.ReadLines(scFile))
                {
                    var t = raw.Trim();
                    if (t.Length < 7 || t[0] == '#') continue;
                    var hashIdx = t.IndexOf('#');
                    var ipPart = (hashIdx > 0 ? t[..hashIdx] : t).Trim();
                    var label = hashIdx > 0 ? t[(hashIdx + 1)..].Trim() : "MassScanner";
                    if (label.Length > 36) label = label[..36];
                    if (IPAddress.TryParse(ipPart, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
                        _maltrailScannerV4[ToUInt32BE(ip)] = string.IsNullOrWhiteSpace(label) ? "MassScanner" : label;
                }
            }
            catch { }
        }

        var scCidrFile = Path.Combine(dataDir, "mass_scanner_cidr.txt");
        if (File.Exists(scCidrFile))
        {
            try
            {
                foreach (var raw in File.ReadLines(scCidrFile))
                {
                    var t = raw.Trim();
                    if (t.Length < 7 || t[0] == '#') continue;
                    var hashIdx = t.IndexOf('#');
                    var cidrPart = (hashIdx > 0 ? t[..hashIdx] : t).Trim();
                    var label = hashIdx > 0 ? t[(hashIdx + 1)..].Trim() : "MassScannerCIDR";
                    if (label.Length > 36) label = label[..36];
                    if (TryParseCidrV4(cidrPart, out uint start, out uint end))
                        _maltrailScannerCidrV4.Add((start, end, string.IsNullOrWhiteSpace(label) ? "MassScannerCIDR" : label));
                }
                _maltrailScannerCidrV4.Sort((a, b) => a.Start.CompareTo(b.Start));
            }
            catch { }
        }

        _dbStatus.Add(new("Maltrail Mass Scanners", "Threat Feed",
            (_maltrailScannerV4.Count + _maltrailScannerCidrV4.Count > 0) ? "Loaded" : "Missing",
            $"{_maltrailScannerV4.Count:N0} IPs + {_maltrailScannerCidrV4.Count:N0} CIDRs",
            File.Exists(scFile) ? File.GetLastWriteTimeUtc(scFile).ToString("yyyy-MM-dd") : "—",
            @"maltrail-master\data\mass_scanner*.txt"));

        var asnFile = Path.Combine(dataDir, "worst_asns.txt");
        if (File.Exists(asnFile))
        {
            try
            {
                foreach (var raw in File.ReadLines(asnFile))
                {
                    var t = raw.Trim();
                    if (t.Length < 7 || t[0] == '#') continue;
                    var comma = t.IndexOf(',');
                    var cidrPart = (comma > 0 ? t[..comma] : t).Trim();
                    var prov = comma > 0 ? t[(comma + 1)..].Trim() : "WorstASN";
                    if (prov.Length > 28) prov = prov[..28];
                    if (TryParseCidrV4(cidrPart, out uint start, out uint end))
                        _maltrailWorstAsnV4.Add((start, end, string.IsNullOrWhiteSpace(prov) ? "WorstASN" : prov));
                }
                _maltrailWorstAsnV4.Sort((a, b) => a.Start.CompareTo(b.Start));
            }
            catch { }
            _dbStatus.Add(new("Maltrail Worst-ASNs", "Threat Feed",
                _maltrailWorstAsnV4.Count > 0 ? "Loaded" : "Missing",
                $"{_maltrailWorstAsnV4.Count:N0} abuse-prone CIDRs",
                File.GetLastWriteTimeUtc(asnFile).ToString("yyyy-MM-dd"),
                @"maltrail-master\data\worst_asns.txt"));
        }
    }

    private static string LookupLabeledCidrV4(List<(uint Start, uint End, string Label)> list, uint ip)
    {
        int lo = 0, hi = list.Count - 1;
        while (lo <= hi)
        {
            int mid = lo + ((hi - lo) >> 1);
            var (start, end, label) = list[mid];
            if (ip < start) hi = mid - 1;
            else if (ip > end) lo = mid + 1;
            else return label;
        }
        return "";
    }

    private bool LookupFireHolV4(uint ip)
    {
        int lo = 0, hi = _fireHolV4.Count - 1;
        while (lo <= hi)
        {
            int mid = lo + ((hi - lo) >> 1);
            var (start, end) = _fireHolV4[mid];
            if (ip < start) hi = mid - 1;
            else if (ip > end) lo = mid + 1;
            else return true;
        }
        return false;
    }

    public string? FindHageziMaliciousDomain(string? domain)
    {
        if (string.IsNullOrWhiteSpace(domain) || _hageziDomains.Count == 0) return null;
        var d = domain.Trim().Trim('.').ToLowerInvariant();
        if (_hageziDomains.Contains(d)) return d;
        var dot = d.IndexOf('.');
        while (dot > 0 && dot < d.Length - 2)
        {
            var parent = d[(dot + 1)..];
            if (_hageziDomains.Contains(parent)) return parent;
            dot = d.IndexOf('.', dot + 1);
        }
        return null;
    }

    public string? FindPhishOrUrlhausDomain(string? domain)
    {
        if (string.IsNullOrWhiteSpace(domain) || _phishUrlhausDomains.Count == 0) return null;
        var d = domain.Trim().Trim('.').ToLowerInvariant();
        if (_phishUrlhausDomains.Contains(d)) return d;
        var dot = d.IndexOf('.');
        while (dot > 0 && dot < d.Length - 2)
        {
            var parent = d[(dot + 1)..];
            if (_phishUrlhausDomains.Contains(parent)) return parent;
            dot = d.IndexOf('.', dot + 1);
        }
        return null;
    }

    public string LookupSpamhausAsnDrop(string? asn)
    {
        if (string.IsNullOrWhiteSpace(asn) || _spamhausAsnDrop.Count == 0) return "";
        var s = asn.Trim();
        if (s.StartsWith("AS", StringComparison.OrdinalIgnoreCase)) s = s[2..];
        return uint.TryParse(s, out var num) && _spamhausAsnDrop.TryGetValue(num, out var lbl) ? lbl : "";
    }

    public string? LookupJa3(string? ja3Md5)
    {
        if (string.IsNullOrWhiteSpace(ja3Md5) || _sslblJa3.Count == 0) return null;
        return _sslblJa3.TryGetValue(ja3Md5.Trim(), out var r) ? r : null;
    }

    private bool TryLoadCompiledFeeds(string path)
    {
        try
        {
            var dto = TrackingDbBundle.LoadBrotliJson<TrackingDbBundle.CompiledThreatFeedsDto>(path);
            if (dto is null) return false;
            _spamhausV4.Clear();
            foreach (var s in dto.SpamhausV4) { var p = s.Split('|'); if (p.Length >= 3 && uint.TryParse(p[0], out var a) && uint.TryParse(p[1], out var b)) _spamhausV4.Add((a, b, p[2])); }
            _spamhausV6.Clear();
            foreach (var s in dto.SpamhausV6) { var p = s.Split('|'); if (p.Length >= 3 && UInt128.TryParse(p[0], out var a) && UInt128.TryParse(p[1], out var b)) _spamhausV6.Add((a, b, p[2])); }
            _spamhausAsnDrop.Clear();
            foreach (var s in dto.SpamhausAsnDrop) { var idx = s.IndexOf('|'); if (idx > 0 && uint.TryParse(s[..idx], out var asn)) _spamhausAsnDrop[asn] = s[(idx + 1)..]; }
            _ipsumV4.Clear();
            foreach (var s in dto.IpsumV4) { var idx = s.IndexOf('|'); if (idx > 0 && uint.TryParse(s[..idx], out var ip) && byte.TryParse(s[(idx + 1)..], out var sc)) _ipsumV4[ip] = sc; }
            _torExits.Clear();
            foreach (var t in dto.TorExits) _torExits.Add(t);
            _c2IntelV4.Clear();
            foreach (var s in dto.C2IntelV4) { var idx = s.IndexOf('|'); if (idx > 0 && uint.TryParse(s[..idx], out var ip)) _c2IntelV4[ip] = s[(idx + 1)..]; }
            _fireHolV4.Clear();
            foreach (var s in dto.FireHolV4) { var idx = s.IndexOf('|'); if (idx > 0 && uint.TryParse(s[..idx], out var a) && uint.TryParse(s[(idx + 1)..], out var b)) _fireHolV4.Add((a, b)); }
            _hageziDomains.Clear();
            foreach (var d in dto.HageziDomains) _hageziDomains.Add(d);
            _maltrailScannerV4.Clear();
            foreach (var s in dto.MaltrailScannerV4) { var idx = s.IndexOf('|'); if (idx > 0 && uint.TryParse(s[..idx], out var ip)) _maltrailScannerV4[ip] = s[(idx + 1)..]; }
            _maltrailScannerCidrV4.Clear();
            foreach (var s in dto.MaltrailScannerCidrV4) { var p = s.Split('|'); if (p.Length >= 3 && uint.TryParse(p[0], out var a) && uint.TryParse(p[1], out var b)) _maltrailScannerCidrV4.Add((a, b, p[2])); }
            _maltrailWorstAsnV4.Clear();
            foreach (var s in dto.MaltrailWorstAsnV4) { var p = s.Split('|'); if (p.Length >= 3 && uint.TryParse(p[0], out var a) && uint.TryParse(p[1], out var b)) _maltrailWorstAsnV4.Add((a, b, p[2])); }
            _feodoC2V4.Clear(); foreach (var ip in dto.FeodoC2V4) _feodoC2V4.Add(ip);
            _cinsArmyV4.Clear(); foreach (var ip in dto.CinsArmyV4) _cinsArmyV4.Add(ip);
            _etCompromisedV4.Clear(); foreach (var ip in dto.EtCompromisedV4) _etCompromisedV4.Add(ip);
            _dshieldV4.Clear();
            foreach (var s in dto.DShieldV4) { var p = s.Split('|'); if (p.Length >= 3 && uint.TryParse(p[0], out var a) && uint.TryParse(p[1], out var b)) _dshieldV4.Add((a, b, p[2])); }
            _greenSnowV4.Clear(); foreach (var ip in dto.GreenSnowV4) _greenSnowV4.Add(ip);
            _blocklistDeV4.Clear(); foreach (var ip in dto.BlocklistDeV4) _blocklistDeV4.Add(ip);
            _phishUrlhausDomains.Clear(); foreach (var d in dto.PhishUrlhausDomains) _phishUrlhausDomains.Add(d);
            _sslblJa3.Clear();
            foreach (var s in dto.SslblJa3) { var idx = s.IndexOf('|'); if (idx > 0) _sslblJa3[s[..idx]] = s[(idx + 1)..]; }

            _dbStatus.Add(new("Compiled Threat Feeds", "Brotli Pack", "Loaded (Fast)", $"{ThreatFeedCount:N0} unified IOCs", dto.BuiltUtc, TrackingDbBundle.CompiledFolderName + "\\" + TrackingDbBundle.ThreatFeedsBundleName));
            return ThreatFeedCount > 0;
        }
        catch { return false; }
    }

    private bool TryLoadCompiledMitre(string path)
    {
        try
        {
            var list = TrackingDbBundle.LoadBrotliJson<List<MitreTechniqueInfo>>(path);
            if (list is not { Count: > 100 }) return false;
            _mitre.Clear();
            foreach (var m in list) _mitre[m.TechniqueId] = m;
            _dbStatus.Add(new("MITRE ATT&CK Enterprise", "Brotli Pack", "Loaded (Fast)", $"{_mitre.Count:N0} techniques", "STIX 2.1", TrackingDbBundle.CompiledFolderName + "\\" + TrackingDbBundle.MitreBundleName));
            return true;
        }
        catch { return false; }
    }

    private void LoadSpamhausAsnDrop(string root)
    {
        var path = Path.Combine(root, @"Spamhaus DROP\asndrop.json");
        if (!File.Exists(path)) return;
        try
        {
            foreach (var raw in File.ReadLines(path))
            {
                var t = raw.Trim();
                if (!t.StartsWith('{')) continue;
                try
                {
                    using var doc = JsonDocument.Parse(t);
                    var r = doc.RootElement;
                    if (!r.TryGetProperty("asn", out var asnEl) || asnEl.ValueKind != JsonValueKind.Number) continue;
                    var asn = asnEl.GetUInt32();
                    var name = r.TryGetProperty("asname", out var nEl) ? nEl.GetString() ?? "" : "";
                    var cc = r.TryGetProperty("cc", out var cEl) ? cEl.GetString() ?? "" : "";
                    _spamhausAsnDrop[asn] = string.IsNullOrWhiteSpace(cc) ? name : $"{name} ({cc})";
                }
                catch { }
            }
            _dbStatus.Add(new("Spamhaus ASN-DROP", "Threat Feed", "Loaded", $"{_spamhausAsnDrop.Count:N0} ASNs", File.GetLastWriteTimeUtc(path).ToString("yyyy-MM-dd"), @"Spamhaus DROP\asndrop.json"));
        }
        catch { }
    }

    private void LoadExtendedKeylessFeeds(string root)
    {
        void LoadIpList(string rel, HashSet<uint> target, string label)
        {
            var p = Path.Combine(root, rel);
            if (!File.Exists(p)) return;
            try
            {
                foreach (var raw in File.ReadLines(p))
                {
                    var t = raw.Trim();
                    if (t.Length < 7 || t[0] == '#' || t[0] == ';') continue;
                    var tok = t.Split(' ', '\t', ',')[0].Trim();
                    if (IPAddress.TryParse(tok, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
                        target.Add(ToUInt32BE(ip));
                }
                _dbStatus.Add(new(label, "Threat Feed", "Loaded", $"{target.Count:N0} IPs", File.GetLastWriteTimeUtc(p).ToString("yyyy-MM-dd"), rel));
            }
            catch { }
        }

        LoadIpList(@"AbuseCH-Feodo\ipblocklist.txt", _feodoC2V4, "Abuse.ch Feodo C2");
        LoadIpList(@"CINS-Army\ci-badguys.txt", _cinsArmyV4, "CINS Army");
        LoadIpList(@"EmergingThreats\compromised-ips.txt", _etCompromisedV4, "ET Compromised IPs");
        LoadIpList(@"GreenSnow\greensnow.txt", _greenSnowV4, "GreenSnow Blocklist");
        LoadIpList(@"BlocklistDE\all.txt", _blocklistDeV4, "Blocklist.de");

        var dsPath = Path.Combine(root, @"DShield\block.txt");
        if (File.Exists(dsPath))
        {
            try
            {
                foreach (var raw in File.ReadLines(dsPath))
                {
                    var t = raw.Trim();
                    if (t.Length < 10 || t[0] == '#' || !char.IsDigit(t[0])) continue;
                    var cols = t.Split('\t', StringSplitOptions.RemoveEmptyEntries);
                    if (cols.Length >= 4 && IPAddress.TryParse(cols[0], out var sIp) && IPAddress.TryParse(cols[1], out var eIp) &&
                        sIp.AddressFamily == AddressFamily.InterNetwork && eIp.AddressFamily == AddressFamily.InterNetwork)
                    {
                        var lbl = cols.Length >= 5 ? cols[4].Trim() : "DShield";
                        if (lbl.Length > 24) lbl = lbl[..24];
                        _dshieldV4.Add((ToUInt32BE(sIp), ToUInt32BE(eIp), lbl));
                    }
                }
                _dshieldV4.Sort((a, b) => a.Start.CompareTo(b.Start));
                _dbStatus.Add(new("SANS ISC DShield", "Threat Feed", "Loaded", $"{_dshieldV4.Count:N0} /24 blocks", File.GetLastWriteTimeUtc(dsPath).ToString("yyyy-MM-dd"), @"DShield\block.txt"));
            }
            catch { }
        }

        var opPath = Path.Combine(root, @"OpenPhish\feed.txt");
        if (File.Exists(opPath))
        {
            int added = 0;
            try
            {
                foreach (var raw in File.ReadLines(opPath))
                {
                    var t = raw.Trim();
                    if (t.Length < 8 || t[0] == '#') continue;
                    if (Uri.TryCreate(t, UriKind.Absolute, out var uri) && !string.IsNullOrWhiteSpace(uri.Host))
                    {
                        if (_phishUrlhausDomains.Add(uri.Host.ToLowerInvariant())) added++;
                    }
                }
                _dbStatus.Add(new("OpenPhish", "Phishing Feed", "Loaded", $"{added:N0} domains", File.GetLastWriteTimeUtc(opPath).ToString("yyyy-MM-dd"), @"OpenPhish\feed.txt"));
            }
            catch { }
        }

        var uhPath = Path.Combine(root, @"AbuseCH-URLhaus\urlhaus-hosts.txt");
        if (File.Exists(uhPath))
        {
            int added = 0;
            try
            {
                foreach (var raw in File.ReadLines(uhPath))
                {
                    var t = raw.Trim();
                    if (t.Length < 8 || t[0] == '#' || t[0] == '!') continue;
                    var parts = t.Split(' ', '\t', StringSplitOptions.RemoveEmptyEntries);
                    var host = parts.Length >= 2 ? parts[1] : parts[0];
                    if (host.Length >= 4 && host.Contains('.') && host != "localhost")
                    {
                        if (_phishUrlhausDomains.Add(host.ToLowerInvariant())) added++;
                    }
                }
                _dbStatus.Add(new("Abuse.ch URLhaus", "Malware Domains", "Loaded", $"{added:N0} domains", File.GetLastWriteTimeUtc(uhPath).ToString("yyyy-MM-dd"), @"AbuseCH-URLhaus\urlhaus-hosts.txt"));
            }
            catch { }
        }

        var ja3Path = Path.Combine(root, @"AbuseCH-SSLBL\ja3_fingerprints.csv");
        if (File.Exists(ja3Path))
        {
            try
            {
                foreach (var raw in File.ReadLines(ja3Path))
                {
                    var t = raw.Trim();
                    if (t.Length < 32 || t[0] == '#') continue;
                    var cols = t.Split(',');
                    if (cols.Length >= 4 && cols[0].Length == 32)
                        _sslblJa3[cols[0].Trim()] = cols[3].Trim();
                }
                _dbStatus.Add(new("Abuse.ch SSLBL JA3", "TLS Fingerprints", "Loaded", $"{_sslblJa3.Count:N0} JA3 MD5s", File.GetLastWriteTimeUtc(ja3Path).ToString("yyyy-MM-dd"), @"AbuseCH-SSLBL\ja3_fingerprints.csv"));
            }
            catch { }
        }
    }

    public (long FeedsBytes, string FeedsSha256, long MitreBytes, string MitreSha256, Dictionary<string, int> Counts) ExportCompiledBundles(string compiledDir)
    {
        var feeds = new TrackingDbBundle.CompiledThreatFeedsDto
        {
            BuiltUtc = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd"),
            SpamhausV4 = _spamhausV4.Select(x => $"{x.Start}|{x.End}|{x.SblId}").ToList(),
            SpamhausV6 = _spamhausV6.Select(x => $"{x.Start}|{x.End}|{x.SblId}").ToList(),
            SpamhausAsnDrop = _spamhausAsnDrop.Select(kv => $"{kv.Key}|{kv.Value}").ToList(),
            IpsumV4 = _ipsumV4.Select(kv => $"{kv.Key}|{kv.Value}").ToList(),
            TorExits = _torExits.ToList(),
            C2IntelV4 = _c2IntelV4.Select(kv => $"{kv.Key}|{kv.Value}").ToList(),
            FireHolV4 = _fireHolV4.Select(x => $"{x.Start}|{x.End}").ToList(),
            HageziDomains = _hageziDomains.ToList(),
            MaltrailScannerV4 = _maltrailScannerV4.Select(kv => $"{kv.Key}|{kv.Value}").ToList(),
            MaltrailScannerCidrV4 = _maltrailScannerCidrV4.Select(x => $"{x.Start}|{x.End}|{x.Label}").ToList(),
            MaltrailWorstAsnV4 = _maltrailWorstAsnV4.Select(x => $"{x.Start}|{x.End}|{x.Provider}").ToList(),
            FeodoC2V4 = _feodoC2V4.ToList(),
            CinsArmyV4 = _cinsArmyV4.ToList(),
            EtCompromisedV4 = _etCompromisedV4.ToList(),
            DShieldV4 = _dshieldV4.Select(x => $"{x.Start}|{x.End}|{x.Label}").ToList(),
            GreenSnowV4 = _greenSnowV4.ToList(),
            BlocklistDeV4 = _blocklistDeV4.ToList(),
            PhishUrlhausDomains = _phishUrlhausDomains.ToList(),
            SslblJa3 = _sslblJa3.Select(kv => $"{kv.Key}|{kv.Value}").ToList()
        };
        var (fB, fH) = TrackingDbBundle.SaveBrotliJson(Path.Combine(compiledDir, TrackingDbBundle.ThreatFeedsBundleName), feeds);
        var (mB, mH) = TrackingDbBundle.SaveBrotliJson(Path.Combine(compiledDir, TrackingDbBundle.MitreBundleName), _mitre.Values.OrderBy(x => x.TechniqueId).ToList());
        var counts = new Dictionary<string, int>
        {
            ["spamhausV4"] = _spamhausV4.Count,
            ["spamhausV6"] = _spamhausV6.Count,
            ["spamhausAsnDrop"] = _spamhausAsnDrop.Count,
            ["ipsumV4"] = _ipsumV4.Count,
            ["torExits"] = _torExits.Count,
            ["c2IntelV4"] = _c2IntelV4.Count,
            ["fireHolV4"] = _fireHolV4.Count,
            ["hageziDomains"] = _hageziDomains.Count,
            ["maltrailScannerV4"] = _maltrailScannerV4.Count,
            ["maltrailScannerCidrV4"] = _maltrailScannerCidrV4.Count,
            ["maltrailWorstAsnV4"] = _maltrailWorstAsnV4.Count,
            ["feodoC2V4"] = _feodoC2V4.Count,
            ["cinsArmyV4"] = _cinsArmyV4.Count,
            ["etCompromisedV4"] = _etCompromisedV4.Count,
            ["dshieldV4"] = _dshieldV4.Count,
            ["greenSnowV4"] = _greenSnowV4.Count,
            ["blocklistDeV4"] = _blocklistDeV4.Count,
            ["phishUrlhausDomains"] = _phishUrlhausDomains.Count,
            ["sslblJa3"] = _sslblJa3.Count,
            ["mitreTechniques"] = _mitre.Count,
            ["totalThreatIocs"] = ThreatFeedCount
        };
        return (fB, fH, mB, mH, counts);
    }

    private void LoadMitreEnterprise(string root)
    {
        var src = Path.Combine(root, "enterprise-attack.json");
        var cacheFile = Path.Combine(_cacheDir, "mitre-enterprise-v1.json");
        if (!File.Exists(src))
        {
            _dbStatus.Add(new("MITRE ATT&CK Enterprise", "STIX 2.1 KB", "Missing", "—", "—", src));
            return;
        }

        try
        {
            var srcStamp = File.GetLastWriteTimeUtc(src).Ticks;
            if (File.Exists(cacheFile) && File.GetLastWriteTimeUtc(cacheFile).Ticks >= srcStamp)
            {
                var list = JsonSerializer.Deserialize<List<MitreTechniqueInfo>>(File.ReadAllText(cacheFile));
                if (list is { Count: > 100 })
                {
                    foreach (var m in list) _mitre[m.TechniqueId] = m;
                    _dbStatus.Add(new("MITRE ATT&CK Enterprise", "STIX 2.1 KB", "Loaded (Cached)", $"{_mitre.Count:N0} techniques",
                        File.GetLastWriteTimeUtc(src).ToString("yyyy-MM-dd"), "enterprise-attack.json"));
                    return;
                }
            }

            // First-run parse of 53 MB STIX 2.1 bundle -> compact cache for instant future launches
            var rawTechs = new Dictionary<string, (string Tid, string Name, string Desc, string Tactics, string Platforms, string Det)>(StringComparer.Ordinal);
            var coaNames = new Dictionary<string, string>(StringComparer.Ordinal);
            var mitLinks = new List<(string CoaId, string TechStixId)>();

            using (var fs = File.OpenRead(src))
            using (var doc = JsonDocument.Parse(fs))
            {
                if (doc.RootElement.TryGetProperty("objects", out var objs))
                {
                    foreach (var obj in objs.EnumerateArray())
                    {
                        var type = obj.TryGetProperty("type", out var tEl) ? tEl.GetString() : "";
                        if (type == "attack-pattern")
                        {
                            if (obj.TryGetProperty("revoked", out var rv) && rv.ValueKind == JsonValueKind.True) continue;
                            if (obj.TryGetProperty("x_mitre_deprecated", out var dep) && dep.ValueKind == JsonValueKind.True) continue;

                            string tid = "";
                            if (obj.TryGetProperty("external_references", out var refs))
                            {
                                foreach (var r in refs.EnumerateArray())
                                {
                                    if (r.TryGetProperty("source_name", out var sn) && sn.GetString() == "mitre-attack" &&
                                        r.TryGetProperty("external_id", out var eid))
                                    {
                                        tid = eid.GetString() ?? "";
                                        break;
                                    }
                                }
                            }
                            if (string.IsNullOrEmpty(tid)) continue;
                            var stixId = obj.TryGetProperty("id", out var idEl) ? idEl.GetString() ?? "" : "";
                            var name = obj.TryGetProperty("name", out var nEl) ? nEl.GetString() ?? "" : "";
                            var desc = obj.TryGetProperty("description", out var dEl) ? CleanMarkdown(dEl.GetString() ?? "", 900) : "";
                            var det = obj.TryGetProperty("x_mitre_detection", out var dtEl) ? CleanMarkdown(dtEl.GetString() ?? "", 600) : "";
                            var plats = obj.TryGetProperty("x_mitre_platforms", out var pEl)
                                ? string.Join(", ", pEl.EnumerateArray().Select(x => x.GetString())) : "";
                            var tactics = "";
                            if (obj.TryGetProperty("kill_chain_phases", out var kc))
                            {
                                tactics = string.Join(", ", kc.EnumerateArray()
                                    .Select(x => x.TryGetProperty("phase_name", out var ph) ? ph.GetString() ?? "" : "")
                                    .Where(x => x.Length > 0));
                            }
                            if (!string.IsNullOrEmpty(stixId))
                                rawTechs[stixId] = (tid, name, desc, tactics, plats, det);
                        }
                        else if (type == "course-of-action")
                        {
                            var id = obj.TryGetProperty("id", out var idEl) ? idEl.GetString() ?? "" : "";
                            var name = obj.TryGetProperty("name", out var nEl) ? nEl.GetString() ?? "" : "";
                            if (!string.IsNullOrEmpty(id) && !string.IsNullOrEmpty(name)) coaNames[id] = name;
                        }
                        else if (type == "relationship" &&
                                 obj.TryGetProperty("relationship_type", out var rt) &&
                                 rt.GetString() == "mitigates")
                        {
                            var sRef = obj.TryGetProperty("source_ref", out var sr) ? sr.GetString() ?? "" : "";
                            var tRef = obj.TryGetProperty("target_ref", out var tr) ? tr.GetString() ?? "" : "";
                            if (sRef.Length > 0 && tRef.Length > 0) mitLinks.Add((sRef, tRef));
                        }
                    }
                }
            }

            var mitsByTech = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            foreach (var (coaId, techStixId) in mitLinks)
            {
                if (!coaNames.TryGetValue(coaId, out var mName)) continue;
                if (!mitsByTech.TryGetValue(techStixId, out var lst)) { lst = []; mitsByTech[techStixId] = lst; }
                if (lst.Count < 8 && !lst.Contains(mName)) lst.Add(mName);
            }

            var built = new List<MitreTechniqueInfo>(rawTechs.Count);
            foreach (var (stixId, t) in rawTechs)
            {
                var mitStr = mitsByTech.TryGetValue(stixId, out var ml) ? string.Join("; ", ml) : "";
                var info = new MitreTechniqueInfo(t.Tid, t.Name, t.Desc, t.Tactics, t.Platforms, t.Det, mitStr);
                _mitre[t.Tid] = info;
                built.Add(info);
            }
            try { File.WriteAllText(cacheFile, JsonSerializer.Serialize(built)); } catch { }
            _dbStatus.Add(new("MITRE ATT&CK Enterprise", "STIX 2.1 KB", "Loaded", $"{_mitre.Count:N0} techniques",
                File.GetLastWriteTimeUtc(src).ToString("yyyy-MM-dd"), "enterprise-attack.json"));
        }
        catch (Exception ex) { _dbStatus.Add(new("MITRE ATT&CK Enterprise", "STIX 2.1 KB", "Error", ex.Message, "—", src)); }
    }

    // ─── Helpers ──────────────────────────────────────────────────────────────────────────────────

    private void CachePut(string key, IpEnrichment val)
    {
        if (_ipCache.Count > 16384) _ipCache.Clear();
        _ipCache[key] = val;
    }

    private string LookupSpamhausV4(uint ip)
    {
        int lo = 0, hi = _spamhausV4.Count - 1;
        while (lo <= hi)
        {
            int mid = (lo + hi) >> 1;
            var r = _spamhausV4[mid];
            if (ip < r.Start) hi = mid - 1;
            else if (ip > r.End) lo = mid + 1;
            else return r.SblId;
        }
        return "";
    }

    private string LookupSpamhausV6(UInt128 ip)
    {
        int lo = 0, hi = _spamhausV6.Count - 1;
        while (lo <= hi)
        {
            int mid = (lo + hi) >> 1;
            var r = _spamhausV6[mid];
            if (ip < r.Start) hi = mid - 1;
            else if (ip > r.End) lo = mid + 1;
            else return r.SblId;
        }
        return "";
    }

    private static bool TryParseCidrV4(string cidr, out uint start, out uint end)
    {
        start = end = 0;
        var slash = cidr.IndexOf('/');
        if (slash <= 0) return false;
        if (!IPAddress.TryParse(cidr[..slash], out var ip) || ip.AddressFamily != AddressFamily.InterNetwork) return false;
        if (!int.TryParse(cidr[(slash + 1)..], out var prefix) || prefix < 0 || prefix > 32) return false;
        uint mask = prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - prefix));
        start = ToUInt32BE(ip) & mask;
        end = start | ~mask;
        return true;
    }

    private static bool TryParseCidrV6(string cidr, out UInt128 start, out UInt128 end)
    {
        start = end = 0;
        var slash = cidr.IndexOf('/');
        if (slash <= 0) return false;
        if (!IPAddress.TryParse(cidr[..slash], out var ip) || ip.AddressFamily != AddressFamily.InterNetworkV6) return false;
        if (!int.TryParse(cidr[(slash + 1)..], out var prefix) || prefix < 0 || prefix > 128) return false;
        var raw = ToUInt128BE(ip);
        UInt128 mask = prefix == 0 ? UInt128.Zero : (UInt128.MaxValue << (128 - prefix));
        start = raw & mask;
        end = start | ~mask;
        return true;
    }

    private static uint ToUInt32BE(IPAddress ip)
    {
        Span<byte> b = stackalloc byte[4];
        ip.TryWriteBytes(b, out _);
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    private static UInt128 ToUInt128BE(IPAddress ip)
    {
        Span<byte> b = stackalloc byte[16];
        ip.TryWriteBytes(b, out _);
        UInt128 v = 0;
        for (int i = 0; i < 16; i++) v = (v << 8) | b[i];
        return v;
    }

    public static bool IsPublicRoutable(IPAddress ip)
    {
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> b = stackalloc byte[4];
            ip.TryWriteBytes(b, out _);
            return b[0] switch
            {
                0 or 10 or 127 => false,
                100 when b[1] >= 64 && b[1] <= 127 => false, // CGNAT
                169 when b[1] == 254 => false,               // Link-local
                172 when b[1] >= 16 && b[1] <= 31 => false,  // RFC1918
                192 when b[1] == 168 => false,               // RFC1918
                >= 224 => false,                             // Multicast/Reserved
                _ => true
            };
        }
        if (ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || ip.IsIPv6SiteLocal || IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.IPv6Any))
            return false;
        Span<byte> v6 = stackalloc byte[16];
        ip.TryWriteBytes(v6, out _);
        if ((v6[0] & 0xFE) == 0xFC) return false; // fc00::/7 ULA
        return true;
    }

    private static string ClassifyPrivateRange(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return "Loopback";
        var s = ip.ToString();
        if (s.StartsWith("169.254.")) return "Link-Local / Cloud Metadata";
        if (ip.IsIPv6LinkLocal) return "IPv6 Link-Local";
        return "Private / LAN";
    }

    private static IpEnrichment PrivateResult(string ip, string label) => new()
    {
        Ip = ip, IsPublic = false, RiskLabel = "PRIVATE", GeoSummary = label
    };

    private static Dictionary<string, object?>? GetMap(Dictionary<string, object?> m, string k)
        => m.TryGetValue(k, out var v) && v is Dictionary<string, object?> sub ? sub : null;

    private static string GetLocalizedEn(Dictionary<string, object?> m, string k)
    {
        var names = GetMap(m, k);
        if (names is null) return "";
        if (names.TryGetValue("en", out var en) && en is not null) return en.ToString() ?? "";
        return names.Values.FirstOrDefault()?.ToString() ?? "";
    }

    private static string GetStr(Dictionary<string, object?> m, string k)
        => m.TryGetValue(k, out var v) && v is not null ? v.ToString() ?? "" : "";

    private static double? GetDouble(Dictionary<string, object?> m, string k)
    {
        if (!m.TryGetValue(k, out var v) || v is null) return null;
        return v switch
        {
            double d => d,
            float f => f,
            int i => i,
            uint u => u,
            string s when double.TryParse(s, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var pd) => pd,
            _ => null
        };
    }

    private static string CleanDash(string s) => string.IsNullOrWhiteSpace(s) || s == "-" ? "" : s;

    private static List<string> ParseCsvRow(string line)
    {
        var res = new List<string>(16);
        var sb = new StringBuilder();
        bool inQ = false;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '"')
            {
                if (inQ && i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
                else inQ = !inQ;
            }
            else if (c == ',' && !inQ) { res.Add(sb.ToString()); sb.Clear(); }
            else sb.Append(c);
        }
        res.Add(sb.ToString());
        return res;
    }

    [GeneratedRegex(@"\[([^\]]+)\]\([^\)]+\)")]
    private static partial Regex MdLinkRegex();

    private static string CleanMarkdown(string s, int maxLen)
    {
        var clean = MdLinkRegex().Replace(s, "$1").Replace("<code>", "").Replace("</code>", "").Replace("\n", " ").Replace("\r", "").Trim();
        while (clean.Contains("  ", StringComparison.Ordinal)) clean = clean.Replace("  ", " ", StringComparison.Ordinal);
        return clean.Length > maxLen ? clean[..maxLen] + "…" : clean;
    }

    [GeneratedRegex(@"(?:DestinationIp|DestIp|DestAddress|RemoteAddress|RemoteIp|ClientIP|ClientAddress|SourceNetworkAddress|SourceAddress|SourceIp|IpAddress|dst_ip|src_ip|src|dst)[=:\s]+(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{4,39})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NamedIpRegex();

    [GeneratedRegex(@"\b(\d{1,3}(?:\.\d{1,3}){3})\b")]
    private static partial Regex AnyIpv4Regex();

    [GeneratedRegex(@"(?:DestinationPort|DestPort|RemotePort|dpt|dport|port)[=:\s]+(\d{1,5})\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NamedPortRegex();

    [GeneratedRegex(@"\b(TCP|UDP|ICMP|HTTP|HTTPS|DNS|SSH|RDP|SMB|TLS|QUIC)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ProtoRegex();

    [GeneratedRegex(@"(?:v|ver|version|build|os|driver|file|sdk|assembly)[=:\s]+$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex VersionPrefixRegex();

    public UnifiedLogEvent EnrichEvent(UnifiedLogEvent ev)
    {
        var ch = ev.ChannelOrPath;
        var isNetChan =
            ch.Contains("Firewall", StringComparison.OrdinalIgnoreCase) ||
            ch.Contains("DNS", StringComparison.OrdinalIgnoreCase) ||
            ch.Contains("TCPIP", StringComparison.OrdinalIgnoreCase) ||
            ch.Contains("SMB", StringComparison.OrdinalIgnoreCase) ||
            ch.Contains("TerminalServices", StringComparison.OrdinalIgnoreCase) ||
            ch.Contains("RemoteDesktop", StringComparison.OrdinalIgnoreCase) ||
            ch.Contains("WinRM", StringComparison.OrdinalIgnoreCase) ||
            ch.Contains("OpenSSH", StringComparison.OrdinalIgnoreCase) ||
            ch.Contains("WFP", StringComparison.OrdinalIgnoreCase) ||
            ch.Contains("DHCP", StringComparison.OrdinalIgnoreCase) ||
            ch.Contains("IIS", StringComparison.OrdinalIgnoreCase) ||
            ch.Contains("NetworkProfile", StringComparison.OrdinalIgnoreCase) ||
            ch.Contains("NCSI", StringComparison.OrdinalIgnoreCase) ||
            ev.Format is "Firewall-W3C" or "HTTP-Combined" or "CEF" or "Syslog" ||
            ev.EventId is 3 or 22 or 4624 or 4625 or 4648 or 5140 or 5145 or 5156 or 5157 or 5158 or 1149;

        var candidateIp = !string.IsNullOrWhiteSpace(ev.DestIp) ? ev.DestIp
            : (!string.IsNullOrWhiteSpace(ev.IpAddress) && ev.IpAddress is not ("-" or "::")) ? ev.IpAddress
            : "";

        bool candidateIsPrivate = string.IsNullOrEmpty(candidateIp) ||
            (IPAddress.TryParse(candidateIp, out var candAddr) && !IsPublicRoutable(candAddr));

        // 1. Always prefer explicit Named IP fields (eliminates false positives on free-form software version strings!)
        if (candidateIsPrivate && ev.Message.Length >= 7)
        {
            foreach (Match nm in NamedIpRegex().Matches(ev.Message))
            {
                if (!IPAddress.TryParse(nm.Groups[1].Value, out var parsed)) continue;
                if (IsPublicRoutable(parsed))
                {
                    candidateIp = parsed.ToString();
                    candidateIsPrivate = false;
                    break;
                }
                if (string.IsNullOrEmpty(candidateIp)) candidateIp = parsed.ToString();
            }
        }

        // 2. Scan bare IPv4 ONLY on real network/firewall/DNS/HTTP events, skipping version-prefixed quads like "Version=12.0.1.2"
        if (candidateIsPrivate && isNetChan && ev.Message.IndexOf('.') >= 0)
        {
            foreach (Match m in AnyIpv4Regex().Matches(ev.Message))
            {
                if (m.Index > 0)
                {
                    var lookStart = Math.Max(0, m.Index - 12);
                    var prefix = ev.Message.Substring(lookStart, m.Index - lookStart);
                    if (VersionPrefixRegex().IsMatch(prefix)) continue;
                }
                if (!IPAddress.TryParse(m.Value, out var parsed)) continue;
                if (IsPublicRoutable(parsed))
                {
                    candidateIp = parsed.ToString();
                    break;
                }
                if (string.IsNullOrEmpty(candidateIp)) candidateIp = parsed.ToString();
            }
        }

        if (!isNetChan && string.IsNullOrEmpty(candidateIp))
            return ev;

        int? port = ev.Port;
        if (!port.HasValue && isNetChan)
        {
            var pm = NamedPortRegex().Match(ev.Message);
            if (pm.Success && int.TryParse(pm.Groups[1].Value, out var pv) && pv is > 0 and <= 65535)
                port = pv;
        }
        var proto = ev.Protocol;
        if (string.IsNullOrEmpty(proto) && isNetChan)
        {
            var prm = ProtoRegex().Match(ev.Message);
            if (prm.Success) proto = prm.Groups[1].Value.ToUpperInvariant();
        }

        if (string.IsNullOrEmpty(candidateIp) || !IsLoaded)
        {
            return ev with
            {
                IsNetworkEvent = true,
                DestIp = candidateIp,
                Port = port,
                Protocol = proto
            };
        }

        var geo = Lookup(candidateIp);
        var tags = new List<string>(8);
        if (!string.IsNullOrEmpty(geo.C2FeedLabel)) tags.Add($"C2:{geo.C2FeedLabel}");
        if (!string.IsNullOrEmpty(geo.SpamhausSblId)) tags.Add($"DROP:{geo.SpamhausSblId}");
        if (geo.IsFireHol) tags.Add("FireHOL");
        if (geo.IpsumScore > 0) tags.Add($"IPsum({geo.IpsumScore})");
        if (geo.IsTor) tags.Add("TOR");
        if (!string.IsNullOrEmpty(geo.MaltrailScannerLabel)) tags.Add($"Scanner:{geo.MaltrailScannerLabel}");
        if (!string.IsNullOrEmpty(geo.MaltrailWorstAsn)) tags.Add($"WorstASN:{geo.MaltrailWorstAsn}");
        if (!string.IsNullOrEmpty(geo.ProxyType) && !geo.IsTor) tags.Add(geo.ProxyType);

        var cityReg = string.Join(", ", new[] { geo.City, geo.Region }.Where(x => !string.IsNullOrEmpty(x)));
        var asnStr = string.Join(" ", new[] { geo.Asn, geo.AsnOrg }.Where(x => !string.IsNullOrEmpty(x)));

        return ev with
        {
            IsNetworkEvent = true,
            DestIp = geo.Ip,
            IpAddress = string.IsNullOrWhiteSpace(ev.IpAddress) || ev.IpAddress == "-" ? geo.Ip : ev.IpAddress,
            Port = port,
            Protocol = proto,
            CountryCode = geo.CountryCode,
            CityRegion = cityReg,
            GeoSummary = geo.GeoSummary,
            AsnInfo = asnStr,
            ProxyThreat = string.Join(" · ", tags),
            IpRiskScore = geo.RiskScore,
            IpRiskLabel = geo.RiskLabel,
            GeoLat = geo.Latitude,
            GeoLon = geo.Longitude
        };
    }

    public void Dispose()
    {
        _geoLiteCity?.Dispose(); _geoLiteAsn?.Dispose(); _geoLiteCountry?.Dispose();
        _dbipCity?.Dispose(); _dbipAsn?.Dispose();
        _ipinfoLite?.Dispose();
        _ip2LocCity?.Dispose(); _ip2LocAsn?.Dispose(); _ip2Proxy?.Dispose();
    }
}
