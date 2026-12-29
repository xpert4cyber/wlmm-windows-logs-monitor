using System.Text.Json.Serialization;

namespace Wlm.Backend;

public enum LogSourceKind
{
    WindowsEventChannel,
    SystemFileLog,
    ThirdPartyFileLog,
    PowerShellTranscript,
    CrashDumpArtifact
}

public enum MonitoringPhase
{
    Idle,
    Scanning,
    Monitoring,
    Stopping
}

public sealed record DiscoveredLogSource
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public required string PathOrChannel { get; init; }
    public required LogSourceKind Kind { get; init; }
    public required string Category { get; init; }
    public string Vendor { get; init; } = "Windows";
    public string Format { get; set; } = "Unknown";
    public string Drive { get; init; } = "";
    public long SizeBytes { get; init; }
    public long MaxSizeBytes { get; init; }
    public long RecordCount { get; init; }
    public bool OsEnabled { get; set; }
    public bool MonitorEnabled { get; set; }
    public bool Accessible { get; set; } = true;
    public bool SelectedForClean { get; set; }
    public bool IsCritical { get; init; }
    public bool RetentionStopOnFull { get; set; }
    public bool AutoBackup { get; set; }
    public string StatusNote { get; set; } = "Ready";
    public DateTimeOffset? LastModifiedUtc { get; init; }
    public DateTimeOffset DiscoveredUtc { get; init; } = DateTimeOffset.UtcNow;
}

public sealed record UnifiedLogEvent
{
    public long Seq { get; init; }
    public required DateTimeOffset TimestampUtc { get; init; }
    public required string SourceId { get; init; }
    public required string SourceName { get; init; }
    public required string SourceKind { get; init; } // "EventChannel" | "FileArtifact" | "SystemFile" | "Transcript"
    public required string Category { get; init; }
    public required string ChannelOrPath { get; init; }
    public required string Severity { get; init; } // "Critical" | "Error" | "Warning" | "Information" | "Verbose" | "AuditFailure" | "AuditSuccess"
    public int? EventId { get; init; }
    public string Provider { get; init; } = "";
    public string Computer { get; init; } = "";
    public string User { get; init; } = "";
    public int? ProcessId { get; init; }
    public string ProcessName { get; init; } = "";
    public string CommandLine { get; init; } = "";
    public string IpAddress { get; init; } = "";
    public required string Message { get; init; }
    public string RawData { get; init; } = "";
    public string Format { get; init; } = "";
    public bool Bookmarked { get; set; }
    public string? ThreatRuleId { get; set; }
    public string? MitreId { get; set; }
    // Live GeoIP & Threat-Intel enrichment (populated offline from "Tracking DB")
    public bool IsNetworkEvent { get; init; }
    public string DestIp { get; init; } = "";
    public int? Port { get; init; }
    public string Protocol { get; init; } = "";
    public string CountryCode { get; init; } = "";
    public string CityRegion { get; init; } = "";
    public string GeoSummary { get; init; } = "";
    public string AsnInfo { get; init; } = "";
    public string ProxyThreat { get; init; } = "";
    public int IpRiskScore { get; init; }
    public string IpRiskLabel { get; init; } = "";
    public double? GeoLat { get; init; }
    public double? GeoLon { get; init; }
}

public sealed record ThreatAlert
{
    public required string Id { get; init; }
    public required string RuleId { get; init; }
    public required string Title { get; init; }
    public required string Description { get; init; }
    public required string Severity { get; init; } // "Critical" | "High" | "Medium" | "Low"
    public required string MitreTactic { get; init; }
    public required string MitreTechnique { get; init; }
    public required DateTimeOffset DetectedUtc { get; init; }
    public required long TriggerEventSeq { get; init; }
    public required string SourceName { get; init; }
    public int? EventId { get; init; }
    public string Evidence { get; init; } = "";
    public string Recommendation { get; init; } = "";
    public int HitCount { get; set; } = 1;
    public DateTimeOffset LastSeenUtc { get; set; }
    public string TriageStatus { get; set; } = "Open"; // "Open" | "Investigating" | "Resolved" | "FalsePositive"
    public string CountryCode { get; init; } = "";
    public string DestIp { get; init; } = "";
}

public sealed record ThreatRuleDefinition
{
    public required string RuleId { get; init; }
    public required string Title { get; init; }
    public required string Severity { get; init; }
    public required string MitreTactic { get; init; }
    public required string MitreTechnique { get; init; }
    public required string Description { get; init; }
    public required string Recommendation { get; init; }
    public string MatchSummary { get; init; } = "";
    public bool Enabled { get; set; } = true;
}

public sealed record ScanProgress
{
    public bool IsScanning { get; set; }
    public string Stage { get; set; } = "Idle"; // "Idle" | "EventChannels" | "Filesystem" | "Classifying" | "Complete" | "Cancelled" | "Error"
    public string CurrentDrive { get; set; } = "";
    public string CurrentPath { get; set; } = "";
    public int DrivesTotal { get; set; }
    public int DrivesCompleted { get; set; }
    public long FoldersScanned { get; set; }
    public long FilesInspected { get; set; }
    public long AccessDeniedCount { get; set; }
    public int ChannelsFound { get; set; }
    public int ChannelsAccessible { get; set; }
    public int FileArtifactsFound { get; set; }
    public int HeadersInspected { get; set; }
    public int HeadersTotal { get; set; }
    public double ElapsedSeconds { get; set; }
    public double PercentEstimate { get; set; }
    public string? ErrorMessage { get; set; }
    public DateTimeOffset? StartedUtc { get; set; }
    public DateTimeOffset? CompletedUtc { get; set; }
}

public sealed record PostureCheck
{
    public required string Id { get; init; }
    public required string Section { get; init; }
    public required string Name { get; init; }
    public required string Status { get; init; } // "Enabled" | "Disabled" | "Warning" | "NotAvailable" | "AccessDenied"
    public required string Severity { get; init; } // "Critical" | "High" | "Medium" | "Low"
    public required string CurrentValue { get; init; }
    public required string RecommendedValue { get; init; }
    public required string Detail { get; init; }
    public string Reference { get; init; } = "";
}

public sealed record PostureSnapshot
{
    public DateTimeOffset CheckedUtc { get; init; } = DateTimeOffset.UtcNow;
    public bool IsAdmin { get; init; }
    public int ComplianceScore { get; init; }
    public int EnabledCount { get; init; }
    public int WarningCount { get; init; }
    public int DisabledCount { get; init; }
    public int AccessDeniedCount { get; init; }
    public int NotAvailableCount { get; init; }
    public bool EnterpriseEngineActive { get; init; }
    public string? LatestSnapshotFile { get; init; }
    public List<string> AvailableSnapshots { get; init; } = [];
    public List<PostureCheck> Checks { get; init; } = [];
}

public sealed record ScriptAuditFinding
{
    public required string Id { get; init; }
    public required string Severity { get; init; } // "Critical" | "High" | "Medium" | "Info"
    public required string Area { get; init; }
    public required string OriginalIssue { get; init; }
    public required string FixedStrategy { get; init; }
}

public sealed record CleanActionResult
{
    public required string SourceId { get; init; }
    public required string Name { get; init; }
    public required string Status { get; init; } // "Cleaned" | "ArchivedAndCleaned" | "Skipped" | "Failed"
    public string Detail { get; init; } = "";
    public string? BackupFile { get; init; }
    public long BytesFreed { get; init; }
}

public sealed record BackupManifestEntry
{
    public required string Id { get; init; }
    public required DateTimeOffset CreatedUtc { get; init; }
    public required string SourceName { get; init; }
    public required string SourceKind { get; init; }
    public required string BackupPath { get; init; }
    public required long SizeBytes { get; init; }
    public required string Sha256 { get; init; }
    public required string Reason { get; init; }
}

public sealed record WlmAuditEntry
{
    public long Index { get; init; }
    public required DateTimeOffset TimestampUtc { get; init; }
    public required string Actor { get; init; }
    public required string Action { get; init; }
    public required string Target { get; init; }
    public required string Outcome { get; init; }
    public string Details { get; init; } = "";
    public required string PrevHash { get; init; }
    public required string EntryHash { get; init; }
}

public sealed class WlmSettings
{
    public int MaxEventsInMemory { get; set; } = 50000;
    public int MaxScanDepth { get; set; } = 0; // 0 = Unlimited full-depth drive scan
    public int TailPollIntervalMs { get; set; } = 1000;
    public int EventPollIntervalMs { get; set; } = 1500;
    public long MaxFileTailReadBytes { get; set; } = 262144; // 256 KB initial tail per file
    // Deep scan is strictly locked to the auto-detected Windows OS drive; fields retained for settings.json compatibility.
    public bool ScanFixedDrives { get; set; } = true;
    public bool ScanRemovableDrives { get; set; } = false;
    public bool ScanNetworkDrives { get; set; } = false;
    public bool EnableSoundEffects { get; set; } = true;
    public bool EnableAlertBellSound { get; set; } = true;
    public string ThemeMode { get; set; } = "Dark"; // "Dark" | "Light"
    public string UiLanguage { get; set; } = "auto"; // "auto" | "en" | "hi" | "es" | "fr" | "de" | "pt" | "ar" | "zh-CN" | "zh-TW" | "ja" | "ko" | "ru" | "id" | "tr" | "it" | "nl"
    public bool AutoArchiveBeforeClean { get; set; } = true;
    public string FileCleanMode { get; set; } = "Truncate"; // "Truncate" | "Delete"
    public string EnterpriseRetentionMode { get; set; } = "Circular"; // "Circular" | "ArchiveWhenFull"
    public string EnterpriseAsrAction { get; set; } = "AuditMode"; // "AuditMode" | "Enabled"
    public bool EnterpriseIncludeAllowedFirewall { get; set; } = false;
    public bool EnterpriseIncludeNoisyFilteringAudit { get; set; } = false;
    public bool EnterpriseAutoEnableSafeOperational { get; set; } = true;
    public bool EnterpriseEnableSysmonInstall { get; set; } = true;
    public int EnterpriseDefenderSampleConsent { get; set; } = 2;
    public string TranscriptDirectory { get; set; } = "";
    public List<string> ExcludedDirectories { get; set; } =
    [
        "$Recycle.Bin",
        "System Volume Information",
        "WinSxS",
        "Windows\\SoftwareDistribution\\Download",
        "Windows\\Installer",
        "node_modules",
        ".git\\objects"
    ];
    public List<string> CustomWatchPaths { get; set; } = [];
}

public sealed record EnterpriseApplyRequest
{
    public bool Enable { get; init; }
    public string? RetentionMode { get; init; }
    public string? AsrAction { get; init; }
    public bool IncludeAllowedFirewall { get; init; }
    public bool IncludeNoisyFilteringAudit { get; init; }
    public bool AutoEnableSafeOperational { get; init; }
    public bool EnableSysmonInstall { get; init; }
    public bool UninstallSysmonOnDisable { get; init; }
    public bool EnableWecService { get; init; }
    public int DefenderSampleConsent { get; init; } = 2;
    public string? SysmonLocalExe { get; init; }
    public string? SysmonLocalConfig { get; init; }
    public string? TranscriptDirectory { get; init; }
    public bool DryRun { get; init; }
}

public sealed record CleanRequest
{
    public List<string> SourceIds { get; init; } = [];
    public bool ArchiveBeforeClean { get; init; } = true;
    public string FileCleanMode { get; init; } = "Truncate"; // "Truncate" | "Delete"
    public bool ConfirmDestructive { get; init; }
    public bool ClearAttributesOnDelete { get; init; }
    public bool TakeOwnershipOnAccessDenied { get; init; }
    public string LockedFilePolicy { get; init; } = "Truncate"; // "Truncate" | "Skip" | "DeleteOnReboot"
    public bool RemoveDeletedFromCatalog { get; init; }
}

public sealed record ToggleSourcesRequest
{
    public List<string> SourceIds { get; init; } = [];
    public bool? MonitorEnabled { get; init; }
    public bool? SyncOsChannel { get; init; }
}

public sealed record TelemetryStatusResponse
{
    public required string Phase { get; init; }
    public required bool IsAdmin { get; init; }
    public required string MachineName { get; init; }
    public required string OsVersion { get; init; }
    public required string UserName { get; init; }
    public required string Version { get; init; }
    public required int TotalSources { get; init; }
    public required int EnabledSources { get; init; }
    public required int EventChannelsCount { get; init; }
    public required int ThirdPartyArtifactsCount { get; init; }
    public required int TotalEventsBuffered { get; init; }
    public required long TotalEventsIngested { get; init; }
    public required double EventsPerSecond { get; init; }
    public required int OpenAlertsCount { get; init; }
    public required int CriticalAlertsCount { get; init; }
    public required long TotalArtifactBytes { get; init; }
    public required int ActiveFileWatchers { get; init; }
    public required int ActiveEventWatchers { get; init; }
    public required double CpuPercent { get; init; }
    public required double MemoryMb { get; init; }
    public required double UptimeSeconds { get; init; }
    public required bool EnterpriseLoggingActive { get; init; }
    public required DateTimeOffset? MonitoringStartedUtc { get; init; }
    public required ScanProgress Scan { get; init; }
    public required Dictionary<string, int> SeverityCounts { get; init; }
    public required Dictionary<string, int> CategoryCounts { get; init; }
    public required List<DriveSummary> Drives { get; init; }
    public required List<EpsPoint> EpsHistory { get; init; }
}

public sealed record DriveSummary
{
    public required string Name { get; init; }
    public required string DriveType { get; init; }
    public required string Label { get; init; }
    public required long TotalBytes { get; init; }
    public required long FreeBytes { get; init; }
    public int ArtifactsFound { get; set; }
    public long ArtifactBytes { get; set; }
}

public sealed record EpsPoint
{
    public required long UnixMs { get; init; }
    public required double Eps { get; init; }
    public required int Alerts { get; init; }
}

public sealed record SseEnvelope
{
    [JsonPropertyName("type")]
    public required string Type { get; init; }

    [JsonPropertyName("payload")]
    public required object Payload { get; init; }
}
