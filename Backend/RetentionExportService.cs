using System.IO.Compression;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Wlm.Backend;

public sealed class RetentionExportService
{
    private readonly WlmState _state;
    private readonly string _backupsDir;
    private readonly string _exportsDir;
    private readonly string _manifestFile;
    private readonly object _manifestLock = new();

    public string BackupsDir => _backupsDir;
    public string ExportsDir => _exportsDir;

    public RetentionExportService(WlmState state)
    {
        _state = state;
        _backupsDir = Path.Combine(state.DataRoot, "Backups");
        _exportsDir = Path.Combine(state.DataRoot, "Exports");
        Directory.CreateDirectory(_backupsDir);
        Directory.CreateDirectory(_exportsDir);
        _manifestFile = Path.Combine(_backupsDir, "manifest.jsonl");
    }

    public sealed record CleanProgressUpdate(
        int Done,
        int Total,
        int Cleaned,
        int Failed,
        int Skipped,
        long BytesFreed,
        string CurrentName,
        CleanActionResult? LastResult);

    public sealed record CleanBatchOutcome(
        List<CleanActionResult> Results,
        int Cleaned,
        int Failed,
        int Skipped,
        long BytesFreed,
        bool WasCancelled,
        string? FullReportPath);

    private sealed class HashingWriteStream : Stream
    {
        private readonly Stream _inner;
        private readonly IncrementalHash _hash;
        public long BytesWritten { get; private set; }

        public HashingWriteStream(Stream inner, IncrementalHash hash)
        {
            _inner = inner;
            _hash = hash;
        }

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => BytesWritten;
        public override long Position { get => BytesWritten; set => throw new NotSupportedException(); }
        public override void Flush() => _inner.Flush();
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count)
        {
            _hash.AppendData(buffer, offset, count);
            _inner.Write(buffer, offset, count);
            BytesWritten += count;
        }
    }

    public List<CleanActionResult> CleanSources(CleanRequest req)
        => ExecuteCleanBatch(req, progress: null, CancellationToken.None).Results;

    public Task<CleanBatchOutcome> CleanSourcesAsync(CleanRequest req, IProgress<CleanProgressUpdate>? progress = null, CancellationToken ct = default)
        => Task.Run(() => ExecuteCleanBatch(req, progress, ct), CancellationToken.None);

    private CleanBatchOutcome ExecuteCleanBatch(CleanRequest req, IProgress<CleanProgressUpdate>? progress, CancellationToken ct)
    {
        var results = new List<CleanActionResult>();
        if (!req.ConfirmDestructive)
        {
            var r = new CleanActionResult
            {
                SourceId = "*",
                Name = "Confirmation Required",
                Status = "Skipped",
                Detail = "Destructive clean operation aborted without explicit confirmation."
            };
            results.Add(r);
            return new CleanBatchOutcome(results, 0, 0, 1, 0, false, null);
        }

        var uniqueIds = req.SourceIds.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var total = uniqueIds.Count;
        var pendingManifest = new List<BackupManifestEntry>(32);
        var dataRootFull = Path.GetFullPath(_state.DataRoot).TrimEnd('\\');
        var dataRootPrefix = dataRootFull + "\\";

        int cleaned = 0, failed = 0, skipped = 0;
        long bytesFreed = 0;
        bool cancelled = false;
        int done = 0;

        try
        {
            foreach (var id in uniqueIds)
            {
                if (ct.IsCancellationRequested)
                {
                    cancelled = true;
                    break;
                }

                CleanActionResult res;
                string displayName = id;
                try
                {
                    var src = _state.GetSource(id);
                    if (src is null)
                    {
                        res = new CleanActionResult { SourceId = id, Name = id, Status = "Skipped", Detail = "Source not found in discovered catalog." };
                    }
                    else
                    {
                        displayName = src.Name;
                        if (src.Kind == LogSourceKind.WindowsEventChannel)
                        {
                            res = CleanEventChannel(src, req.ArchiveBeforeClean, pendingManifest, ct);
                        }
                        else if (IsProtectedPath(src.PathOrChannel, dataRootFull, dataRootPrefix, out var whyProtected))
                        {
                            res = new CleanActionResult { SourceId = src.Id, Name = src.Name, Status = "Skipped", Detail = whyProtected };
                        }
                        else
                        {
                            res = CleanFileLog(
                                src,
                                req.ArchiveBeforeClean,
                                req.FileCleanMode,
                                pendingManifest,
                                ct,
                                req.ClearAttributesOnDelete,
                                req.TakeOwnershipOnAccessDenied,
                                req.LockedFilePolicy,
                                dataRootFull,
                                dataRootPrefix);
                        }

                        if (res.Status is "Cleaned" or "ArchivedAndCleaned")
                        {
                            if (req.RemoveDeletedFromCatalog &&
                                src.Kind != LogSourceKind.WindowsEventChannel &&
                                req.FileCleanMode.Equals("Delete", StringComparison.OrdinalIgnoreCase) &&
                                !File.Exists(src.PathOrChannel))
                            {
                                _state.RemoveSource(src.Id);
                            }
                            else
                            {
                                var updated = src.Kind == LogSourceKind.WindowsEventChannel
                                    ? src with { SizeBytes = 0, RecordCount = 0 }
                                    : (res.Detail.Contains("next reboot", StringComparison.OrdinalIgnoreCase)
                                        ? src with { MonitorEnabled = false, StatusNote = "Pending Reboot Delete" }
                                        : (req.FileCleanMode.Equals("Delete", StringComparison.OrdinalIgnoreCase)
                                            ? src with { SizeBytes = 0, MonitorEnabled = false, StatusNote = File.Exists(src.PathOrChannel) ? "Truncated (locked)" : "Deleted" }
                                            : src with { SizeBytes = 0 }));
                                _state.UpsertSource(updated);
                            }
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    cancelled = true;
                    break;
                }
                catch (Exception ex)
                {
                    res = new CleanActionResult { SourceId = id, Name = displayName, Status = "Failed", Detail = ex.Message };
                }

                results.Add(res);
                done++;
                if (res.Status is "Cleaned" or "ArchivedAndCleaned")
                {
                    cleaned++;
                    bytesFreed += res.BytesFreed;
                }
                else if (res.Status == "Failed") failed++;
                else skipped++;

                if (pendingManifest.Count >= 25)
                    FlushBackupManifestBatch(pendingManifest);

                progress?.Report(new CleanProgressUpdate(done, total, cleaned, failed, skipped, bytesFreed, displayName, res));
            }
        }
        finally
        {
            FlushBackupManifestBatch(pendingManifest);
        }

        string? fullReportPath = null;
        if (results.Count > 500)
        {
            try
            {
                var stamp = DateTime.UtcNow.ToString("yyyyMMdd_HHmmss");
                fullReportPath = Path.Combine(_exportsDir, $"wlmm-clean-report-{stamp}.txt");
                using var sw = new StreamWriter(fullReportPath, append: false, Encoding.UTF8);
                sw.WriteLine($"WLMM Clean Report — {DateTimeOffset.UtcNow:u} | Cancelled={cancelled}");
                sw.WriteLine($"Cleaned={cleaned} Failed={failed} Skipped={skipped} Freed={bytesFreed} bytes");
                sw.WriteLine(new string('-', 80));
                foreach (var r in results)
                    sw.WriteLine($"[{r.Status}] {r.Name} — {r.Detail}");
            }
            catch { fullReportPath = null; }
        }

        _state.AuditTrail.Record(
            "CLEAN_LOGS",
            $"{total} source(s)",
            cancelled ? "Cancelled" : "Completed",
            $"Cleaned={cleaned}, Failed={failed}, Skipped={skipped}, Freed={bytesFreed} B, Archive={req.ArchiveBeforeClean}, Mode={req.FileCleanMode}");

        return new CleanBatchOutcome(results, cleaned, failed, skipped, bytesFreed, cancelled, fullReportPath);
    }

    private static bool IsProtectedPath(string path, string dataRootFull, string dataRootPrefix, out string reason)
    {
        reason = "";
        if (string.IsNullOrWhiteSpace(path))
        {
            reason = "Empty path.";
            return true;
        }
        if (path.Contains("\\winevt\\Logs\\", StringComparison.OrdinalIgnoreCase))
        {
            reason = "Never delete/truncate active OS backing files inside \\winevt\\Logs\\ — clean via the corresponding Windows Event Channel.";
            return true;
        }
        try
        {
            var full = Path.GetFullPath(path);
            if (full.Equals(dataRootFull, StringComparison.OrdinalIgnoreCase) ||
                full.StartsWith(dataRootPrefix, StringComparison.OrdinalIgnoreCase))
            {
                reason = "Protected WLMM data/backup/audit directory (cannot clean itself).";
                return true;
            }
            var dbRoot = TrackingDbService.ResolveTrackingDbRoot();
            if (!string.IsNullOrWhiteSpace(dbRoot))
            {
                var dbFull = Path.GetFullPath(dbRoot);
                var dbPrefix = dbFull.EndsWith(Path.DirectorySeparatorChar) ? dbFull : dbFull + Path.DirectorySeparatorChar;
                if (full.Equals(dbFull, StringComparison.OrdinalIgnoreCase) ||
                    full.StartsWith(dbPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    reason = "Protected WLMM Tracking DB directory (never delete threat intel / sample databases during Clean).";
                    return true;
                }
            }
        }
        catch { }
        return false;
    }

    private long _lastFreeSpaceCheckTick;
    private long _cachedFreeSpaceBytes = long.MaxValue;

    private bool HasSufficientBackupSpace(long neededBytes, out string message)
    {
        message = "";
        try
        {
            var now = Environment.TickCount64;
            if (now - Volatile.Read(ref _lastFreeSpaceCheckTick) >= 2000 || _cachedFreeSpaceBytes < Math.Max(512L * 1024 * 1024, neededBytes * 2))
            {
                var root = Path.GetPathRoot(Path.GetFullPath(_backupsDir));
                if (!string.IsNullOrWhiteSpace(root))
                {
                    var di = new DriveInfo(root);
                    if (di.IsReady)
                    {
                        _cachedFreeSpaceBytes = di.AvailableFreeSpace;
                        Volatile.Write(ref _lastFreeSpaceCheckTick, now);
                    }
                }
            }
            long minRequired = Math.Max(256L * 1024 * 1024, neededBytes + 64L * 1024 * 1024);
            if (_cachedFreeSpaceBytes < minRequired)
            {
                message = $"Low disk space ({_cachedFreeSpaceBytes / (1024 * 1024)} MB free; need ≥ {minRequired / (1024 * 1024)} MB) — aborted backup/clean safely.";
                return false;
            }
        }
        catch { }
        return true;
    }

    private static string ClassifyFileCleanError(string path, Exception ex)
    {
        var p = path.ToLowerInvariant();
        if (ex is UnauthorizedAccessException)
        {
            if (p.Contains("\\windows defender\\") || p.Contains("\\mpcmdrun") || p.Contains("\\mplog"))
                return "Protected by Microsoft Defender Tamper Protection (SYSTEM-only).";
            if (p.Contains("\\windows\\logs\\cbs\\") || p.Contains("\\windows\\logs\\dism\\") || p.Contains("\\windows\\panther\\") || p.Contains("\\system32\\logfiles\\"))
                return "Protected by Windows / TrustedInstaller ACL (OS-managed log).";
            return $"Access denied by OS/service ACL or security software ({ex.Message}).";
        }
        if (ex is IOException io)
        {
            var hr = io.HResult & 0xFFFF;
            if (hr is 32 or 33) // ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION
                return "Locked exclusively by an active process/service (close the app or stop the trace to clean).";
            if (hr == 112) // ERROR_DISK_FULL
                return "Disk is full while writing archive backup.";
            return $"I/O error: {io.Message}";
        }
        if (ex is PathTooLongException) return "Path exceeded OS limit.";
        return ex.Message;
    }

    private static T RetryOnSharingViolation<T>(Func<T> op, CancellationToken ct)
    {
        int[] delaysMs = [100, 250];
        for (int attempt = 0; ; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            try { return op(); }
            catch (IOException io) when (attempt < delaysMs.Length && (io.HResult & 0xFFFF) is 32 or 33)
            {
                Thread.Sleep(delaysMs[attempt]);
            }
        }
    }

    private CleanActionResult CleanEventChannel(DiscoveredLogSource src, bool archive, List<BackupManifestEntry> pendingManifest, CancellationToken ct)
    {
        if (!src.Accessible)
            return new CleanActionResult { SourceId = src.Id, Name = src.Name, Status = "Failed", Detail = "Access Denied — Run WLMM as Administrator." };

        string? backupPath = null;
        bool actuallyEmpty = src.RecordCount == 0 && src.SizeBytes == 0;
        if (archive && !actuallyEmpty)
        {
            if (!HasSufficientBackupSpace(src.SizeBytes, out var spaceErr))
                return new CleanActionResult { SourceId = src.Id, Name = src.Name, Status = "Failed", Detail = spaceErr };

            var safeName = SanitizeFileName(src.Name);
            backupPath = Path.Combine(_backupsDir, $"{safeName}_{DateTime.UtcNow:yyyyMMdd_HHmmss}_{Guid.NewGuid().ToString("N")[..6]}.evtx");
            var (expOk, expOut) = WindowsEventMonitor.ExportChannelEvtx(src.PathOrChannel, backupPath, ct);
            if (!expOk)
            {
                try { if (File.Exists(backupPath)) File.Delete(backupPath); } catch { }
                return new CleanActionResult { SourceId = src.Id, Name = src.Name, Status = ct.IsCancellationRequested ? "Skipped" : "Failed", Detail = $"Archive before clear failed (aborted for safety): {expOut}" };
            }
            QueueManifestEntry(pendingManifest, src.Name, "EventChannel", backupPath, "Archive-before-clear");
        }

        var (ok, outMsg) = WindowsEventMonitor.ClearChannel(src.PathOrChannel, ct);
        if (ok)
        {
            var detail = backupPath is not null
                ? "Exported .evtx backup and cleared channel (Event ID 1102/104 recorded)."
                : (actuallyEmpty ? "Empty channel cleared via wevtutil cl." : "Channel cleared via wevtutil cl.");
            return new CleanActionResult
            {
                SourceId = src.Id, Name = src.Name,
                Status = backupPath is not null ? "ArchivedAndCleaned" : "Cleaned",
                Detail = detail,
                BackupFile = backupPath,
                BytesFreed = src.SizeBytes
            };
        }
        return new CleanActionResult { SourceId = src.Id, Name = src.Name, Status = "Failed", Detail = outMsg, BackupFile = backupPath };
    }

    private static bool IsOsCriticalPathForPrivilegeEscalation(string path, string dataRootFull, string dataRootPrefix)
    {
        if (string.IsNullOrWhiteSpace(path)) return true;
        try
        {
            var full = Path.GetFullPath(path);
            var root = Path.GetPathRoot(full);
            if (!string.IsNullOrEmpty(root) && string.Equals(full.TrimEnd('\\'), root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                return true;
            if (full.Equals(dataRootFull, StringComparison.OrdinalIgnoreCase) || full.StartsWith(dataRootPrefix, StringComparison.OrdinalIgnoreCase))
                return true;

            string[] protectedTokens =
            [
                "\\winevt\\logs\\",
                "\\windows\\system32\\",
                "\\windows\\syswow64\\",
                "\\windows\\winsxs\\",
                "\\windows\\boot\\",
                "\\windows\\servicing\\",
                "\\windows\\logs\\cbs\\",
                "\\windows\\logs\\dism\\",
                "\\windows defender\\",
                "\\system volume information\\"
            ];
            foreach (var tok in protectedTokens)
            {
                if (full.Contains(tok, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }
        catch { return true; }
    }

    private const int MoveFileDelayUntilReboot = 0x4;
    private const uint TokenAdjustPrivileges = 0x0020;
    private const uint TokenQuery = 0x0008;
    private const uint SePrivilegeEnabled = 0x00000002;
    private static int _takeOwnPrivAttempted;

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid { public uint LowPart; public int HighPart; }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivileges { public uint PrivilegeCount; public Luid Luid; public uint Attributes; }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool MoveFileExW(string lpExistingFileName, string? lpNewFileName, int dwFlags);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LookupPrivilegeValueW(string? lpSystemName, string lpName, out Luid lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(IntPtr tokenHandle, bool disableAllPrivileges, ref TokenPrivileges newState, uint bufferLength, IntPtr previousState, IntPtr returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    private static void EnsureTakeOwnershipPrivilegeOnce()
    {
        if (Interlocked.CompareExchange(ref _takeOwnPrivAttempted, 1, 0) != 0) return;
        IntPtr token = IntPtr.Zero;
        try
        {
            using var proc = System.Diagnostics.Process.GetCurrentProcess();
            if (!OpenProcessToken(proc.Handle, TokenAdjustPrivileges | TokenQuery, out token)) return;
            if (!LookupPrivilegeValueW(null, "SeTakeOwnershipPrivilege", out var luid)) return;
            var tp = new TokenPrivileges { PrivilegeCount = 1, Luid = luid, Attributes = SePrivilegeEnabled };
            AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
        }
        catch { }
        finally
        {
            if (token != IntPtr.Zero) CloseHandle(token);
        }
    }

    private static bool TryTakeOwnershipAndGrantAdmin(string path)
    {
        try
        {
            EnsureTakeOwnershipPrivilegeOnce();
            var fi = new FileInfo(path);
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var ownerSec = fi.GetAccessControl(AccessControlSections.Owner);
            ownerSec.SetOwner(adminSid);
            fi.SetAccessControl(ownerSec);

            var aclSec = fi.GetAccessControl(AccessControlSections.Access);
            aclSec.AddAccessRule(new FileSystemAccessRule(adminSid, FileSystemRights.FullControl, AccessControlType.Allow));
            fi.SetAccessControl(aclSec);
            return true;
        }
        catch { return false; }
    }

    private CleanActionResult CleanFileLog(
        DiscoveredLogSource src,
        bool archive,
        string mode,
        List<BackupManifestEntry> pendingManifest,
        CancellationToken ct,
        bool clearAllAttributes,
        bool takeOwnershipOnDenied,
        string lockedFilePolicy,
        string dataRootFull,
        string dataRootPrefix)
    {
        var path = src.PathOrChannel;
        FileAttributes originalAttrs = FileAttributes.Normal;
        bool clearedAttrs = false;
        bool tookOwnership = false;
        var isOsCritical = IsOsCriticalPathForPrivilegeEscalation(path, dataRootFull, dataRootPrefix);
        try
        {
            if (!File.Exists(path))
                return new CleanActionResult { SourceId = src.Id, Name = src.Name, Status = "Skipped", Detail = "File no longer exists." };

            var fi = new FileInfo(path);
            var size = fi.Length;
            try { originalAttrs = fi.Attributes; } catch { }

            // Avoid failing on empty 0-byte locked/protected log files during Truncate
            if (size == 0 && !mode.Equals("Delete", StringComparison.OrdinalIgnoreCase))
                return new CleanActionResult { SourceId = src.Id, Name = src.Name, Status = "Skipped", Detail = "Already 0 bytes." };

            string? backupPath = null;

            if (archive && size > 0)
            {
                if (!HasSufficientBackupSpace(Math.Min(size, 512L * 1024 * 1024), out var spaceErr))
                    return new CleanActionResult { SourceId = src.Id, Name = src.Name, Status = "Failed", Detail = spaceErr };

                var safeName = SanitizeFileName(src.Name);
                backupPath = Path.Combine(_backupsDir, $"{safeName}_{DateTime.UtcNow:yyyyMMdd_HHmmss}_{Guid.NewGuid().ToString("N")[..6]}.gz");
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                long compressedLen = 0;
                try
                {
                    RetryOnSharingViolation(() =>
                    {
                        hash.GetHashAndReset();
                        using var srcStream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536, FileOptions.SequentialScan);
                        using var outStream = File.Create(backupPath);
                        using var hashing = new HashingWriteStream(outStream, hash);
                        using var gz = new GZipStream(hashing, CompressionLevel.Fastest, leaveOpen: true);
                        var buf = new byte[65536];
                        int read;
                        while ((read = srcStream.Read(buf, 0, buf.Length)) > 0)
                        {
                            ct.ThrowIfCancellationRequested();
                            gz.Write(buf, 0, read);
                        }
                        gz.Flush();
                        gz.Dispose();
                        compressedLen = hashing.BytesWritten;
                        return true;
                    }, ct);

                    var sha = Convert.ToHexStringLower(hash.GetHashAndReset());
                    pendingManifest.Add(new BackupManifestEntry
                    {
                        Id = $"bak_{Guid.NewGuid():N}"[..14],
                        CreatedUtc = DateTimeOffset.UtcNow,
                        SourceName = src.Name,
                        SourceKind = "FileLog",
                        BackupPath = backupPath,
                        SizeBytes = compressedLen,
                        Sha256 = sha,
                        Reason = "Archive-before-clean"
                    });
                }
                catch
                {
                    try { if (File.Exists(backupPath)) File.Delete(backupPath); } catch { }
                    throw;
                }
            }

            void ClearAttributesIfNeeded()
            {
                var mask = (clearAllAttributes && mode.Equals("Delete", StringComparison.OrdinalIgnoreCase) && !isOsCritical)
                    ? (FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System)
                    : FileAttributes.ReadOnly;
                if ((originalAttrs & mask) != 0)
                {
                    try
                    {
                        var cleaned = originalAttrs & ~mask;
                        File.SetAttributes(path, cleaned == 0 ? FileAttributes.Normal : cleaned);
                        clearedAttrs = true;
                    }
                    catch { }
                }
            }

            ClearAttributesIfNeeded();

            if (mode.Equals("Delete", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    try
                    {
                        RetryOnSharingViolation(() => { File.Delete(path); return true; }, ct);
                    }
                    catch (UnauthorizedAccessException) when (takeOwnershipOnDenied && _state.IsAdmin && !isOsCritical)
                    {
                        if (!TryTakeOwnershipAndGrantAdmin(path)) throw;
                        tookOwnership = true;
                        ClearAttributesIfNeeded();
                        RetryOnSharingViolation(() => { File.Delete(path); return true; }, ct);
                    }

                    var notes = new List<string>();
                    if (tookOwnership) notes.Add("ownership taken");
                    if (clearedAttrs) notes.Add(clearAllAttributes && !isOsCritical ? "attributes cleared" : "ReadOnly cleared");
                    var suffix = notes.Count > 0 ? $" ({string.Join(", ", notes)})." : ".";
                    return new CleanActionResult
                    {
                        SourceId = src.Id, Name = src.Name,
                        Status = backupPath is not null ? "ArchivedAndCleaned" : "Cleaned",
                        Detail = $"Log file permanently deleted{suffix}",
                        BackupFile = backupPath,
                        BytesFreed = size
                    };
                }
                catch (IOException io) when ((io.HResult & 0xFFFF) is 32 or 33)
                {
                    if (string.Equals(lockedFilePolicy, "Skip", StringComparison.OrdinalIgnoreCase))
                    {
                        if (clearedAttrs) { try { File.SetAttributes(path, originalAttrs); } catch { } }
                        return new CleanActionResult
                        {
                            SourceId = src.Id, Name = src.Name,
                            Status = "Skipped",
                            Detail = "Locked by active process — skipped per locked-file policy.",
                            BackupFile = backupPath
                        };
                    }

                    if (string.Equals(lockedFilePolicy, "DeleteOnReboot", StringComparison.OrdinalIgnoreCase))
                    {
                        if (isOsCritical)
                        {
                            if (clearedAttrs) { try { File.SetAttributes(path, originalAttrs); } catch { } }
                            return new CleanActionResult
                            {
                                SourceId = src.Id, Name = src.Name,
                                Status = "Skipped",
                                Detail = "OS-critical path — refused reboot deletion for system stability.",
                                BackupFile = backupPath
                            };
                        }
                        if (MoveFileExW(path, null, MoveFileDelayUntilReboot))
                        {
                            return new CleanActionResult
                            {
                                SourceId = src.Id, Name = src.Name,
                                Status = backupPath is not null ? "ArchivedAndCleaned" : "Cleaned",
                                Detail = "Scheduled for permanent deletion on next reboot (MoveFileEx — locked by active process).",
                                BackupFile = backupPath,
                                BytesFreed = 0
                            };
                        }
                        var err = Marshal.GetLastWin32Error();
                        if (clearedAttrs) { try { File.SetAttributes(path, originalAttrs); } catch { } }
                        return new CleanActionResult
                        {
                            SourceId = src.Id, Name = src.Name,
                            Status = "Failed",
                            Detail = $"Failed to schedule reboot deletion (Win32 error {err}).",
                            BackupFile = backupPath
                        };
                    }

                    // Default safe fallback: Truncate to 0 bytes to reclaim disk space immediately while file is held open
                    if (size == 0)
                    {
                        if (clearedAttrs) { try { File.SetAttributes(path, originalAttrs); } catch { } }
                        return new CleanActionResult { SourceId = src.Id, Name = src.Name, Status = "Skipped", Detail = "Already 0 bytes (open by active process; cannot unlink)." };
                    }

                    RetryOnSharingViolation(() =>
                    {
                        using var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
                        fs.SetLength(0);
                        fs.Flush();
                        return true;
                    }, ct);

                    if (clearedAttrs) { try { File.SetAttributes(path, originalAttrs); } catch { } }
                    return new CleanActionResult
                    {
                        SourceId = src.Id, Name = src.Name,
                        Status = backupPath is not null ? "ArchivedAndCleaned" : "Cleaned",
                        Detail = "Truncated to 0 bytes (in use by active process — cannot unlink while open).",
                        BackupFile = backupPath,
                        BytesFreed = size
                    };
                }
            }
            else
            {
                // Truncate safely preserves existing ACLs & open service file handles!
                RetryOnSharingViolation(() =>
                {
                    using var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
                    fs.SetLength(0);
                    fs.Flush();
                    return true;
                }, ct);

                if (clearedAttrs) { try { File.SetAttributes(path, originalAttrs); } catch { } }
                return new CleanActionResult
                {
                    SourceId = src.Id, Name = src.Name,
                    Status = backupPath is not null ? "ArchivedAndCleaned" : "Cleaned",
                    Detail = clearedAttrs ? "Truncated to 0 bytes (ReadOnly cleared & restored)." : "Truncated to 0 bytes (preserves ACLs & active handles).",
                    BackupFile = backupPath,
                    BytesFreed = size
                };
            }
        }
        catch (OperationCanceledException)
        {
            if (clearedAttrs) { try { File.SetAttributes(path, originalAttrs); } catch { } }
            throw;
        }
        catch (Exception ex)
        {
            if (clearedAttrs) { try { File.SetAttributes(path, originalAttrs); } catch { } }
            return new CleanActionResult { SourceId = src.Id, Name = src.Name, Status = "Failed", Detail = ClassifyFileCleanError(path, ex) };
        }
    }

    public (string FilePath, string FileName, string ContentType, string Sha256) ExportEvents(string format)
    {
        var events = _state.SnapshotAllEvents();
        var stamp = DateTime.UtcNow.ToString("yyyyMMdd_HHmmss");
        string fileName, contentType, content;

        switch (format.ToLowerInvariant())
        {
            case "csv":
                fileName = $"wlmm-events-{stamp}.csv";
                contentType = "text/csv; charset=utf-8";
                var sb = new StringBuilder();
                sb.AppendLine("Seq,TimestampUtc,Severity,EventId,SourceKind,Category,SourceName,Provider,User,ProcessId,IpAddress,MitreId,Message");
                foreach (var e in events)
                {
                    sb.AppendLine(string.Join(",",
                        e.Seq,
                        CsvEsc(e.TimestampUtc.ToString("o")),
                        CsvEsc(e.Severity),
                        e.EventId?.ToString() ?? "",
                        CsvEsc(e.SourceKind),
                        CsvEsc(e.Category),
                        CsvEsc(e.SourceName),
                        CsvEsc(e.Provider),
                        CsvEsc(e.User),
                        e.ProcessId?.ToString() ?? "",
                        CsvEsc(e.IpAddress),
                        CsvEsc(e.MitreId ?? ""),
                        CsvEsc(e.Message)));
                }
                content = sb.ToString();
                break;

            case "ndjson" or "jsonl":
                fileName = $"wlmm-events-{stamp}.jsonl";
                contentType = "application/x-ndjson; charset=utf-8";
                content = string.Join(Environment.NewLine, events.Select(e => JsonSerializer.Serialize(e, WlmState.JsonOptions)));
                break;

            case "html":
                fileName = $"wlmm-soc-report-{stamp}.html";
                contentType = "text/html; charset=utf-8";
                content = BuildHtmlReport(events);
                break;

            default:
                fileName = $"wlmm-events-{stamp}.json";
                contentType = "application/json; charset=utf-8";
                var status = _state.BuildStatus();
                content = JsonSerializer.Serialize(new
                {
                    exportedUtc = DateTimeOffset.UtcNow,
                    host = status.MachineName,
                    isAdmin = status.IsAdmin,
                    totalEvents = events.Count,
                    openAlerts = _state.GetAlerts(take: 200),
                    events
                }, new JsonSerializerOptions(WlmState.JsonOptions) { WriteIndented = true });
                break;
        }

        var fullPath = Path.Combine(_exportsDir, fileName);
        var bytes = Encoding.UTF8.GetBytes(content);
        File.WriteAllBytes(fullPath, bytes);
        var hash = Convert.ToHexStringLower(SHA256.HashData(bytes));

        RecordBackup(fileName, "Export", fullPath, $"Export ({format.ToUpperInvariant()})");
        _state.AuditTrail.Record("EXPORT_REPORT", fileName, "Success", $"Format={format}, Events={events.Count}, SHA256={hash[..16]}…");

        return (fullPath, fileName, contentType, hash);
    }

    public (string ZipPath, string FileName, long SizeBytes, string Sha256) ExportForensicCaseBundleZip(
        LogIntelligenceEngine intelligence,
        TelemetryPostureService posture,
        CustomHuntEngine hunt)
    {
        var stamp = DateTime.UtcNow.ToString("yyyyMMdd_HHmmss");
        var fileName = $"WLMM_ForensicCase_{Environment.MachineName}_{stamp}.zip";
        var zipPath = Path.Combine(_exportsDir, fileName);
        var stageDir = Path.Combine(Path.GetTempPath(), $"wlmm-case-{Guid.NewGuid():N}");
        Directory.CreateDirectory(stageDir);

        try
        {
            var opts = new JsonSerializerOptions(WlmState.JsonOptions) { WriteIndented = true };
            var post = posture.CollectPosture();
            var intel = intelligence.BuildSnapshot(_state, post);
            var comp = CustomHuntEngine.BuildComplianceMatrix(post);
            var events = _state.SnapshotAllEvents();
            var alerts = _state.GetAlerts(take: 0);

            File.WriteAllText(Path.Combine(stageDir, "events.json"), JsonSerializer.Serialize(events, opts));
            File.WriteAllText(Path.Combine(stageDir, "alerts.json"), JsonSerializer.Serialize(alerts, opts));
            File.WriteAllText(Path.Combine(stageDir, "intelligence.json"), JsonSerializer.Serialize(intel, opts));
            File.WriteAllText(Path.Combine(stageDir, "posture.json"), JsonSerializer.Serialize(post, opts));
            File.WriteAllText(Path.Combine(stageDir, "compliance_matrix.json"), JsonSerializer.Serialize(comp, opts));
            File.WriteAllText(Path.Combine(stageDir, "ioc_watchlist.json"), JsonSerializer.Serialize(hunt.IocEntries, opts));
            File.WriteAllText(Path.Combine(stageDir, "fim_baseline.json"), JsonSerializer.Serialize(hunt.FimBaseline, opts));

            if (File.Exists(_state.AuditTrail.AuditFilePath))
                File.Copy(_state.AuditTrail.AuditFilePath, Path.Combine(stageDir, "wlmm-audit.jsonl"), overwrite: true);

            // Build SHA-256 chain-of-custody manifest over every evidence file inside the bundle
            var sb = new StringBuilder();
            foreach (var f in Directory.GetFiles(stageDir).OrderBy(x => x))
            {
                using var fs = File.OpenRead(f);
                var h = Convert.ToHexStringLower(SHA256.HashData(fs));
                sb.AppendLine($"{h}  {Path.GetFileName(f)}");
            }
            File.WriteAllText(Path.Combine(stageDir, "manifest.sha256"), sb.ToString());

            if (File.Exists(zipPath)) File.Delete(zipPath);
            ZipFile.CreateFromDirectory(stageDir, zipPath, CompressionLevel.Optimal, includeBaseDirectory: false);

            string zipHash;
            using (var zfs = File.OpenRead(zipPath))
                zipHash = Convert.ToHexStringLower(SHA256.HashData(zfs));
            RecordBackup(fileName, "CaseBundle", zipPath, "Forensic Case Bundle (.zip)");
            var fi = new FileInfo(zipPath);
            _state.AuditTrail.Record("EXPORT_CASE_BUNDLE", fileName, "Success", $"Events={events.Count}, Alerts={alerts.Count}, SHA256={zipHash[..16]}…");
            return (zipPath, fileName, fi.Length, zipHash);
        }
        finally
        {
            try { if (Directory.Exists(stageDir)) Directory.Delete(stageDir, recursive: true); } catch { }
        }
    }

    public List<BackupManifestEntry> GetBackups()
    {
        lock (_manifestLock)
        {
            var list = new List<BackupManifestEntry>();
            if (!File.Exists(_manifestFile)) return list;
            foreach (var line in File.ReadLines(_manifestFile))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                try
                {
                    var e = JsonSerializer.Deserialize<BackupManifestEntry>(line, WlmState.JsonOptions);
                    if (e is not null) list.Add(e);
                }
                catch { }
            }
            return list.OrderByDescending(b => b.CreatedUtc).Take(200).ToList();
        }
    }

    public sealed record BackupVerifyResult(bool Valid, string Message, string Expected = "", string Actual = "")
    {
        public override string ToString() => $"{(Valid ? "✓" : "✗")} {Message}" + (Expected.Length > 0 ? $"\n\nExpected: {Expected}\nActual:   {Actual}" : "");
    }

    public BackupVerifyResult VerifyBackupHash(string backupId)
    {
        var entry = GetBackups().FirstOrDefault(b => b.Id == backupId);
        if (entry is null) return new BackupVerifyResult(false, "Backup entry not found.");
        if (!File.Exists(entry.BackupPath)) return new BackupVerifyResult(false, "File missing from disk.");
        using var fs = File.OpenRead(entry.BackupPath);
        var actual = Convert.ToHexStringLower(SHA256.HashData(fs));
        var ok = string.Equals(actual, entry.Sha256, StringComparison.OrdinalIgnoreCase);
        return new BackupVerifyResult(ok, ok ? "SHA-256 chain-of-custody verified intact." : "MISMATCH! File may have been modified.", entry.Sha256, actual);
    }

    private void QueueManifestEntry(List<BackupManifestEntry> pending, string sourceName, string kind, string path, string reason)
    {
        try
        {
            var fi = new FileInfo(path);
            using var fs = File.OpenRead(path);
            var sha = Convert.ToHexStringLower(SHA256.HashData(fs));
            pending.Add(new BackupManifestEntry
            {
                Id = $"bak_{Guid.NewGuid():N}"[..14],
                CreatedUtc = DateTimeOffset.UtcNow,
                SourceName = sourceName,
                SourceKind = kind,
                BackupPath = path,
                SizeBytes = fi.Length,
                Sha256 = sha,
                Reason = reason
            });
        }
        catch { }
    }

    private void FlushBackupManifestBatch(List<BackupManifestEntry> pending)
    {
        if (pending.Count == 0) return;
        try
        {
            var sb = new StringBuilder(pending.Count * 180);
            foreach (var entry in pending)
                sb.AppendLine(JsonSerializer.Serialize(entry, WlmState.JsonOptions));
            lock (_manifestLock)
            {
                File.AppendAllText(_manifestFile, sb.ToString(), Encoding.UTF8);
            }
        }
        catch { }
        finally
        {
            pending.Clear();
        }
    }

    private void RecordBackup(string sourceName, string kind, string path, string reason)
    {
        try
        {
            var fi = new FileInfo(path);
            using var fs = File.OpenRead(path);
            var sha = Convert.ToHexStringLower(SHA256.HashData(fs));
            var entry = new BackupManifestEntry
            {
                Id = $"bak_{Guid.NewGuid():N}"[..14],
                CreatedUtc = DateTimeOffset.UtcNow,
                SourceName = sourceName,
                SourceKind = kind,
                BackupPath = path,
                SizeBytes = fi.Length,
                Sha256 = sha,
                Reason = reason
            };
            lock (_manifestLock)
            {
                File.AppendAllText(_manifestFile, JsonSerializer.Serialize(entry, WlmState.JsonOptions) + Environment.NewLine, Encoding.UTF8);
            }
        }
        catch { }
    }

    private string BuildHtmlReport(List<UnifiedLogEvent> events)
    {
        var st = _state.BuildStatus();
        var alerts = _state.GetAlerts(take: 50);
        var sb = new StringBuilder();
        sb.Append("""
        <!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>WLMM Executive SOC Report</title>
        <style>body{font-family:Segoe UI,system-ui,sans-serif;background:#0a0e17;color:#e5eef9;margin:32px;}
        h1{color:#5eead4;}table{width:100%;border-collapse:collapse;margin:16px 0;font-size:12px;}
        th,td{border:1px solid #1e2a3d;padding:6px 8px;text-align:left;vertical-align:top;}
        th{background:#121b2b;color:#7dd3fc;}.kpi{display:inline-block;background:#111a29;border:1px solid #1e2a3d;border-radius:10px;padding:12px 18px;margin:0 12px 12px 0;}
        </style></head><body>
        """);
        sb.Append($"<h1>WLMM &mdash; Windows Logs Management &amp; Monitoring Report</h1>");
        sb.Append($"<p>Host: <strong>{WebUtility.HtmlEncode(st.MachineName)}</strong> | Generated: {DateTimeOffset.UtcNow:u} | Elevated: {st.IsAdmin}</p>");
        sb.Append($"<div class='kpi'>Sources: <strong>{st.TotalSources}</strong></div>");
        sb.Append($"<div class='kpi'>Events: <strong>{events.Count}</strong></div>");
        sb.Append($"<div class='kpi'>Open Alerts: <strong>{alerts.Count}</strong></div>");
        sb.Append("<h2>Threat Alerts</h2><table><tr><th>Severity</th><th>MITRE</th><th>Title</th><th>Source</th><th>Evidence</th></tr>");
        foreach (var a in alerts)
        {
            sb.Append($"<tr><td>{WebUtility.HtmlEncode(a.Severity)}</td><td>{WebUtility.HtmlEncode(a.MitreTechnique)}</td><td>{WebUtility.HtmlEncode(a.Title)}</td><td>{WebUtility.HtmlEncode(a.SourceName)}</td><td>{WebUtility.HtmlEncode(a.Evidence)}</td></tr>");
        }
        sb.Append("</table><h2>Recent Events (up to 300)</h2><table><tr><th>Time (UTC)</th><th>Severity</th><th>ID</th><th>Source</th><th>Message</th></tr>");
        foreach (var e in events.Take(300))
        {
            sb.Append($"<tr><td>{e.TimestampUtc:yyyy-MM-dd HH:mm:ss}</td><td>{WebUtility.HtmlEncode(e.Severity)}</td><td>{e.EventId?.ToString() ?? ""}</td><td>{WebUtility.HtmlEncode(e.SourceName)}</td><td>{WebUtility.HtmlEncode(e.Message)}</td></tr>");
        }
        sb.Append("</table></body></html>");
        return sb.ToString();
    }

    private static string CsvEsc(string s)
    {
        // Defend against CSV formula injection (Excel/Calc CWE-1236)!
        var safe = s;
        if (safe.Length > 0 && safe[0] is '=' or '+' or '-' or '@' or '\t' or '\r')
            safe = "'" + safe;
        return "\"" + safe.Replace("\"", "\"\"") + "\"";
    }

    private static string SanitizeFileName(string name)
    {
        var invalid = Path.GetInvalidFileNameChars();
        var clean = new string(name.Select(c => invalid.Contains(c) || c == '/' || c == '\\' ? '_' : c).ToArray());
        return clean.Length > 80 ? clean[..80] : clean;
    }
}
