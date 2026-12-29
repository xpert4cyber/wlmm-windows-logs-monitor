using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Wlm.Backend;

public static partial class LogParsers
{
    [GeneratedRegex(@"^(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+(ALLOW|DROP|INFO|WARN|WARNING|ERROR|ERR|CRITICAL|CRIT|FATAL|DEBUG|TRACE)\b", RegexOptions.IgnoreCase)]
    private static partial Regex TimestampLevelRegex();

    [GeneratedRegex(@"^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})\s+(ALLOW|DROP)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(\d+|-)\s+(\d+|-))?", RegexOptions.IgnoreCase)]
    private static partial Regex FirewallRegex();

    [GeneratedRegex(@"^(\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+""([^""]+)""\s+(\d{3})\s+(\d+|-)", RegexOptions.IgnoreCase)]
    private static partial Regex ApacheNginxRegex();

    [GeneratedRegex(@"^CEF:\d+\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)$")]
    private static partial Regex CefRegex();

    [GeneratedRegex(@"\b(critical|fatal|panic|emergency|alert)\b", RegexOptions.IgnoreCase)]
    private static partial Regex CritWordRegex();

    [GeneratedRegex(@"\b(error|err|exception|failed|failure|denied|unauthorized|forbidden|timeout|crash|segfault|unhandled|blocked|drop)\b", RegexOptions.IgnoreCase)]
    private static partial Regex ErrWordRegex();

    [GeneratedRegex(@"\b(warn|warning|retry|deprecated|throttl|suspicious|mismatch)\b", RegexOptions.IgnoreCase)]
    private static partial Regex WarnWordRegex();

    [GeneratedRegex(@"\b(debug|trace|verbose)\b", RegexOptions.IgnoreCase)]
    private static partial Regex VerboseWordRegex();

    [GeneratedRegex(@"\b(?:\d{1,3}\.){3}\d{1,3}\b")]
    private static partial Regex IpRegex();

    [GeneratedRegex(@"\b(?:pid|processid)[=:\s]+(\d{1,7})\b", RegexOptions.IgnoreCase)]
    private static partial Regex PidRegex();

    [GeneratedRegex(@"^(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")]
    private static partial Regex LeadingIsoDateRegex();

    [GeneratedRegex(@"^<(\d{1,3})>(?:1\s+)?(\S+\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s*(.*)$")]
    private static partial Regex SyslogRegex();

    public static string DetectFormat(string filePath, string? firstNonEmptyLine)
    {
        var ext = Path.GetExtension(filePath).ToLowerInvariant();
        if (ext is ".evtx" or ".evt") return "EVTX";
        if (ext == ".etl") return "ETL";
        if (ext == ".blg") return "PerfMon";
        if (ext == ".dmp") return "CrashDump";
        if (ext is ".jsonl" or ".ndjson") return "JSONL";
        if (ext == ".syslog") return "Syslog";
        if (ext == ".csv") return "CSV";

        var name = Path.GetFileName(filePath).ToLowerInvariant();
        if (name.Contains("pfirewall")) return "Firewall-W3C";
        if (name.StartsWith("powershell_transcript")) return "PS-Transcript";

        if (!string.IsNullOrWhiteSpace(firstNonEmptyLine))
        {
            var t = firstNonEmptyLine.Trim();
            if (t.StartsWith('{') && t.EndsWith('}')) return "JSONL";
            if (t.StartsWith("#Fields:") || t.StartsWith("#Software:")) return "W3C";
            if (t.StartsWith("CEF:")) return "CEF";
            if (t.StartsWith("LEEF:")) return "LEEF";
            if (FirewallRegex().IsMatch(t)) return "Firewall-W3C";
            if (ApacheNginxRegex().IsMatch(t)) return "HTTP-Combined";
            if (SyslogRegex().IsMatch(t)) return "Syslog";
        }
        return "Plaintext";
    }

    public static UnifiedLogEvent? ParseLine(DiscoveredLogSource source, string rawLine)
    {
        if (string.IsNullOrWhiteSpace(rawLine)) return null;
        var line = rawLine.TrimEnd('\r', '\n');
        if (line.Length == 0) return null;

        // Skip W3C comment directives when tailing IIS / firewall logs
        if (line.StartsWith("#Fields:", StringComparison.OrdinalIgnoreCase) ||
            line.StartsWith("#Software:", StringComparison.OrdinalIgnoreCase) ||
            line.StartsWith("#Version:", StringComparison.OrdinalIgnoreCase) ||
            line.StartsWith("#Date:", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var kindStr = source.Kind switch
        {
            LogSourceKind.WindowsEventChannel => "EventChannel",
            LogSourceKind.SystemFileLog => "SystemFile",
            LogSourceKind.PowerShellTranscript => "Transcript",
            _ => "FileArtifact"
        };

        // 1. JSON / NDJSON
        var trimmed = line.Trim();
        if (trimmed.StartsWith('{') && trimmed.EndsWith('}'))
        {
            var ev = TryParseJson(source, kindStr, trimmed);
            if (ev is not null) return ev;
        }

        // 2. CEF
        var cef = CefRegex().Match(trimmed);
        if (cef.Success)
        {
            var sevNum = int.TryParse(cef.Groups[6].Value, out var s) ? s : 3;
            var sev = sevNum >= 9 ? "Critical" : sevNum >= 7 ? "Error" : sevNum >= 4 ? "Warning" : "Information";
            return new UnifiedLogEvent
            {
                TimestampUtc = DateTimeOffset.UtcNow,
                SourceId = source.Id,
                SourceName = source.Name,
                SourceKind = kindStr,
                Category = source.Category,
                ChannelOrPath = source.PathOrChannel,
                Severity = sev,
                Provider = $"{cef.Groups[1].Value} {cef.Groups[2].Value}".Trim(),
                Computer = Environment.MachineName,
                IpAddress = ExtractIp(cef.Groups[7].Value),
                Message = cef.Groups[5].Value,
                RawData = Truncate(line, 4096),
                Format = "CEF"
            };
        }

        // 3. Windows Firewall (pfirewall.log)
        var fw = FirewallRegex().Match(trimmed);
        if (fw.Success)
        {
            var action = fw.Groups[3].Value.ToUpperInvariant();
            var proto = fw.Groups[4].Value.ToUpperInvariant();
            var srcIp = fw.Groups[5].Value;
            var dstIp = fw.Groups[6].Value;
            int? srcPort = int.TryParse(fw.Groups[7].Value, out var spv) && spv is > 0 and <= 65535 ? spv : null;
            int? dstPort = int.TryParse(fw.Groups[8].Value, out var dpv) && dpv is > 0 and <= 65535 ? dpv : null;
            bool dstPub = System.Net.IPAddress.TryParse(dstIp, out var da) && TrackingDbService.IsPublicRoutable(da);
            bool srcPub = System.Net.IPAddress.TryParse(srcIp, out var sa) && TrackingDbService.IsPublicRoutable(sa);
            var remoteIp = dstPub ? dstIp : (srcPub ? srcIp : dstIp);
            var port = dstPort ?? srcPort;
            var ts = DateTimeOffset.TryParse($"{fw.Groups[1].Value} {fw.Groups[2].Value}", CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var parsed)
                ? parsed.ToUniversalTime() : DateTimeOffset.UtcNow;
            return new UnifiedLogEvent
            {
                TimestampUtc = ts,
                SourceId = source.Id,
                SourceName = source.Name,
                SourceKind = kindStr,
                Category = "Firewall",
                ChannelOrPath = source.PathOrChannel,
                Severity = action == "DROP" ? "Warning" : "Information",
                Provider = "Windows Firewall",
                Computer = Environment.MachineName,
                IpAddress = srcIp,
                DestIp = remoteIp,
                Port = port,
                Protocol = proto,
                IsNetworkEvent = true,
                Message = $"Firewall {action} {proto} {srcIp}{(srcPort.HasValue ? ":" + srcPort : "")} -> {dstIp}{(dstPort.HasValue ? ":" + dstPort : "")}",
                RawData = Truncate(line, 2048),
                Format = "Firewall-W3C"
            };
        }

        // 4. Apache / Nginx Combined
        var http = ApacheNginxRegex().Match(trimmed);
        if (http.Success)
        {
            var ip = http.Groups[1].Value;
            var user = http.Groups[2].Value == "-" ? "" : http.Groups[2].Value;
            var req = http.Groups[4].Value;
            var code = int.TryParse(http.Groups[5].Value, out var c) ? c : 200;
            var sev = code >= 500 ? "Error" : code >= 400 ? "Warning" : "Information";
            var ts = DateTimeOffset.TryParseExact(http.Groups[3].Value, "dd/MMM/yyyy:HH:mm:ss zzz", CultureInfo.InvariantCulture, DateTimeStyles.None, out var hts)
                ? hts.ToUniversalTime() : DateTimeOffset.UtcNow;
            return new UnifiedLogEvent
            {
                TimestampUtc = ts,
                SourceId = source.Id,
                SourceName = source.Name,
                SourceKind = kindStr,
                Category = source.Category,
                ChannelOrPath = source.PathOrChannel,
                Severity = sev,
                EventId = code,
                Provider = source.Vendor,
                Computer = Environment.MachineName,
                User = user,
                IpAddress = ip,
                DestIp = ip,
                Protocol = "HTTP",
                IsNetworkEvent = true,
                Message = $"HTTP {code} {req} from {ip}",
                RawData = Truncate(line, 4096),
                Format = "HTTP-Combined"
            };
        }

        // 5. Syslog
        var sys = SyslogRegex().Match(trimmed);
        if (sys.Success)
        {
            var pri = int.TryParse(sys.Groups[1].Value, out var p) ? p : 14;
            var sysSev = (pri & 0x7) switch
            {
                0 or 1 or 2 => "Critical",
                3 => "Error",
                4 => "Warning",
                7 => "Verbose",
                _ => "Information"
            };
            var pid = int.TryParse(sys.Groups[5].Value, out var pidVal) ? pidVal : (int?)null;
            var sysTs = ParseSyslogTimestamp(sys.Groups[2].Value);
            return new UnifiedLogEvent
            {
                TimestampUtc = sysTs,
                SourceId = source.Id,
                SourceName = source.Name,
                SourceKind = kindStr,
                Category = source.Category,
                ChannelOrPath = source.PathOrChannel,
                Severity = sysSev,
                Provider = sys.Groups[4].Value,
                Computer = sys.Groups[3].Value,
                ProcessId = pid,
                IpAddress = ExtractIp(sys.Groups[6].Value),
                Message = Truncate(sys.Groups[6].Value, 1200),
                RawData = Truncate(line, 4096),
                Format = "Syslog"
            };
        }

        // 6. General timestamp + severity + heuristics
        var timestamp = DateTimeOffset.UtcNow;
        var dateMatch = LeadingIsoDateRegex().Match(trimmed);
        if (dateMatch.Success)
        {
            var dtRaw = dateMatch.Groups[1].Value.Replace(',', '.');
            if (DateTimeOffset.TryParse(dtRaw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var parsedTs))
            {
                timestamp = parsedTs.ToUniversalTime();
            }
        }

        var severity = InferSeverity(trimmed);
        int? parsedPid = null;
        var pidMatch = PidRegex().Match(trimmed);
        if (pidMatch.Success && int.TryParse(pidMatch.Groups[1].Value, out var pv))
            parsedPid = pv;

        return new UnifiedLogEvent
        {
            TimestampUtc = timestamp,
            SourceId = source.Id,
            SourceName = source.Name,
            SourceKind = kindStr,
            Category = source.Category,
            ChannelOrPath = source.PathOrChannel,
            Severity = severity,
            Provider = source.Vendor,
            Computer = Environment.MachineName,
            ProcessId = parsedPid,
            IpAddress = ExtractIp(trimmed),
            Message = Truncate(trimmed, 1200),
            RawData = Truncate(line, 4096),
            Format = source.Format
        };
    }

    private static UnifiedLogEvent? TryParseJson(DiscoveredLogSource source, string kindStr, string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return null;
            var root = doc.RootElement;

            string GetStr(params string[] names)
            {
                foreach (var n in names)
                {
                    foreach (var prop in root.EnumerateObject())
                    {
                        if (prop.Name.Equals(n, StringComparison.OrdinalIgnoreCase))
                        {
                            return prop.Value.ValueKind == JsonValueKind.String
                                ? (prop.Value.GetString() ?? "")
                                : prop.Value.ToString();
                        }
                    }
                }
                return "";
            }

            var msg = GetStr("message", "msg", "event", "description", "detail", "action", "summary");
            if (string.IsNullOrWhiteSpace(msg)) msg = Truncate(json, 800);

            var sevRaw = GetStr("level", "severity", "lvl", "logLevel", "status");
            var sev = InferSeverity(!string.IsNullOrWhiteSpace(sevRaw) ? sevRaw : msg);

            var tsRaw = GetStr("timestamp", "time", "ts", "@timestamp", "datetime", "createdUtc");
            var ts = DateTimeOffset.TryParse(tsRaw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var dt)
                ? dt.ToUniversalTime() : DateTimeOffset.UtcNow;

            var evIdRaw = GetStr("eventId", "event_id", "code", "id");
            int? evId = int.TryParse(evIdRaw, out var eid) ? eid : null;
            var jsonSrcIp = GetStr("ip", "src_ip", "clientIp", "remoteAddr") is { Length: > 0 } ip ? ip : ExtractIp(msg);
            var jsonDstIp = GetStr("dest_ip", "destIp", "dst_ip", "destination_ip", "remote_ip");
            var jsonPortRaw = GetStr("destPort", "dst_port", "port", "remotePort");
            int? jsonPort = int.TryParse(jsonPortRaw, out var jp) && jp is > 0 and <= 65535 ? jp : null;
            var jsonProto = GetStr("protocol", "proto").ToUpperInvariant();

            return new UnifiedLogEvent
            {
                TimestampUtc = ts,
                SourceId = source.Id,
                SourceName = source.Name,
                SourceKind = kindStr,
                Category = source.Category,
                ChannelOrPath = source.PathOrChannel,
                Severity = sev,
                EventId = evId,
                Provider = GetStr("provider", "logger", "service", "component", "source") is { Length: > 0 } prov ? prov : source.Vendor,
                Computer = GetStr("host", "computer", "hostname") is { Length: > 0 } h ? h : Environment.MachineName,
                User = GetStr("user", "username", "account"),
                CommandLine = GetStr("commandLine", "cmd", "command"),
                IpAddress = jsonSrcIp,
                DestIp = !string.IsNullOrEmpty(jsonDstIp) ? jsonDstIp : jsonSrcIp,
                Port = jsonPort,
                Protocol = jsonProto,
                IsNetworkEvent = !string.IsNullOrEmpty(jsonDstIp) || jsonPort.HasValue,
                Message = Truncate(msg, 1200),
                RawData = Truncate(json, 4096),
                Format = "JSONL"
            };
        }
        catch
        {
            return null;
        }
    }

    public static string InferSeverity(string text)
    {
        var tl = TimestampLevelRegex().Match(text);
        if (tl.Success)
        {
            var token = tl.Groups[2].Value.ToUpperInvariant();
            if (token is "CRITICAL" or "CRIT" or "FATAL") return "Critical";
            if (token is "ERROR" or "ERR") return "Error";
            if (token is "WARN" or "WARNING" or "DROP") return "Warning";
            if (token is "DEBUG" or "TRACE") return "Verbose";
            return "Information";
        }
        if (CritWordRegex().IsMatch(text)) return "Critical";
        if (ErrWordRegex().IsMatch(text)) return "Error";
        if (WarnWordRegex().IsMatch(text)) return "Warning";
        if (VerboseWordRegex().IsMatch(text)) return "Verbose";
        return "Information";
    }

    private static DateTimeOffset ParseSyslogTimestamp(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return DateTimeOffset.UtcNow;
        var s = raw.Trim();
        if (DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var iso))
            return iso.ToUniversalTime();
        // RFC3164: "Oct  5 14:22:01" or "Oct 12 14:22:01" (no year)
        var norm = string.Join(' ', s.Split(' ', StringSplitOptions.RemoveEmptyEntries));
        if (DateTime.TryParseExact(norm, ["MMM d HH:mm:ss", "MMM dd HH:mm:ss"], CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var dt))
        {
            var local = new DateTimeOffset(DateTime.Now.Year, dt.Month, dt.Day, dt.Hour, dt.Minute, dt.Second, TimeZoneInfo.Local.GetUtcOffset(DateTime.Now));
            if (local > DateTimeOffset.Now.AddDays(2)) local = local.AddYears(-1);
            return local.ToUniversalTime();
        }
        return DateTimeOffset.UtcNow;
    }

    [GeneratedRegex(@"(?:v|ver|version|build|os|driver|file|sdk|assembly|rev|release)[=:\s]+$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex VersionPrefixRegex();

    private static string ExtractIp(string text)
    {
        foreach (Match m in IpRegex().Matches(text))
        {
            if (m.Index > 0)
            {
                var start = Math.Max(0, m.Index - 14);
                if (VersionPrefixRegex().IsMatch(text.Substring(start, m.Index - start)))
                    continue;
            }
            if (System.Net.IPAddress.TryParse(m.Value, out var parsed) &&
                parsed.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            {
                return parsed.ToString();
            }
        }
        return "";
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max] + "…";
}
