using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;

namespace Wlm.Backend;

/// <summary>
/// Portable, path-independent Brotli-compressed database container format for WLMM's Tracking DB.
/// Zero external NuGet dependencies (built-in .NET BrotliStream), SHA-256 verified via manifest.json.
/// Reduces 15+ GB / 530k raw text files down to a compact, ultra-fast offline runtime layer.
/// </summary>
public static class TrackingDbBundle
{
    public const string CompiledFolderName = "wlmm-compiled";
    public const string ArchivesFolderName = "archives";
    public const string ManifestFileName = "manifest.json";
    public const string MitreBundleName = "mitre-attack.json.br";
    public const string ThreatFeedsBundleName = "threat-feeds.json.br";
    public const string CorpusBundleName = "intel-corpus.json.br";

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
    };

    public static (long Bytes, string Sha256) SaveBrotliJson<T>(string path, T payload)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var tmp = path + ".tmp";
        using (var fs = File.Create(tmp))
        using (var br = new BrotliStream(fs, CompressionLevel.SmallestSize, leaveOpen: false))
        {
            JsonSerializer.Serialize(br, payload, JsonOpts);
        }
        File.Move(tmp, path, overwrite: true);
        var fi = new FileInfo(path);
        using var read = File.OpenRead(path);
        var hash = Convert.ToHexStringLower(SHA256.HashData(read));
        return (fi.Length, hash);
    }

    public static T? LoadBrotliJson<T>(string path)
    {
        if (!File.Exists(path)) return default;
        using var fs = File.OpenRead(path);
        using var br = new BrotliStream(fs, CompressionMode.Decompress, leaveOpen: false);
        return JsonSerializer.Deserialize<T>(br, JsonOpts);
    }

    public sealed class CompiledThreatFeedsDto
    {
        public string Schema { get; set; } = "wlmm-feeds-v1";
        public string BuiltUtc { get; set; } = "";
        public List<string> SpamhausV4 { get; set; } = [];      // "start|end|sbl"
        public List<string> SpamhausV6 { get; set; } = [];      // "start|end|sbl"
        public List<string> SpamhausAsnDrop { get; set; } = []; // "asn|label"
        public List<string> IpsumV4 { get; set; } = [];         // "ipUint|score"
        public List<string> TorExits { get; set; } = [];
        public List<string> C2IntelV4 { get; set; } = [];       // "ipUint|label"
        public List<string> FireHolV4 { get; set; } = [];       // "start|end"
        public List<string> HageziDomains { get; set; } = [];
        public List<string> MaltrailScannerV4 { get; set; } = [];     // "ipUint|label"
        public List<string> MaltrailScannerCidrV4 { get; set; } = []; // "start|end|label"
        public List<string> MaltrailWorstAsnV4 { get; set; } = [];    // "start|end|provider"
        public List<uint> FeodoC2V4 { get; set; } = [];
        public List<uint> CinsArmyV4 { get; set; } = [];
        public List<uint> EtCompromisedV4 { get; set; } = [];
        public List<string> DShieldV4 { get; set; } = [];       // "start|end|label"
        public List<uint> GreenSnowV4 { get; set; } = [];
        public List<uint> BlocklistDeV4 { get; set; } = [];
        public List<string> PhishUrlhausDomains { get; set; } = [];
        public List<string> SslblJa3 { get; set; } = [];        // "md5|reason"
    }

    public sealed class CompiledCorpusDto
    {
        public string Schema { get; set; } = "wlmm-corpus-v1";
        public string BuiltUtc { get; set; } = "";
        public List<LolbasEntry> Lolbas { get; set; } = [];
        public List<LolDriverEntry> Drivers { get; set; } = [];
        public List<LolRmmEntry> LolRmm { get; set; } = [];
        public List<HijackLibEntry> HijackLibs { get; set; } = [];
        public List<CisaKevEntry> CisaKev { get; set; } = [];
        public List<HuntKeywordEntry> HuntKeywords { get; set; } = [];
        public List<AtomicRefEntry> Atomic { get; set; } = [];
        public List<string> SigHashes { get; set; } = [];
        public List<string> BadDomains { get; set; } = [];
        public List<string> ScannerIps { get; set; } = [];
        public List<ExternalRuleEntry> Rules { get; set; } = [];
        public List<CorpusFolderStatus> Repos { get; set; } = [];
        public int EvtxSamples { get; set; }
    }

    public sealed class CompiledManifest
    {
        public string Schema { get; set; } = "wlmm-trackingdb-v2";
        public string BuiltUtc { get; set; } = "";
        public Dictionary<string, string> BundleSha256 { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, long> BundleBytes { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, string> ArchiveSha256 { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, long> ArchiveBytes { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, int> Counts { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public List<string> Sources { get; set; } = [];
    }
}
