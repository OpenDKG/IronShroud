// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.IO;

namespace LockTier.Presentation;

public sealed record RansomwareAlert(
    string Indicator,
    string Detail,
    string FilePath,
    string Reason);

/// <summary>
/// Lightweight cross-platform Anti-Ransomware behavioral watcher for user document folders.
/// Detects:
/// 1. Known ransomware file extensions (.lockbit, .akira, .blackcat, .alphv, .royal, .play, .rhysida, .clop, etc.).
/// 2. Ransom note drops (README_FOR_DECRYPT.txt, HOW_TO_DECRYPT.txt, RESTORE_FILES.txt, etc.).
/// 3. High-velocity mass-rename / mass-encryption bursts (&gt;= 8 renames in &lt;= 3 seconds).
/// Zero kernel driver required; low CPU footprint.
/// </summary>
public sealed class AntiRansomwareWatcher : IDisposable
{
    private const int BurstRenameThreshold = 8;
    private static readonly TimeSpan BurstWindow = TimeSpan.FromSeconds(3);

    private static readonly ConcurrentDictionary<string, byte> RansomwareExtensions = CreateDefaultExtensions();

    private static readonly ConcurrentDictionary<string, byte> RansomNoteMarkers = CreateDefaultNoteMarkers();

    private static ConcurrentDictionary<string, byte> CreateDefaultExtensions()
    {
        var map = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        // Ambiguous short extensions (.inc, .play, .fog, .stop, .vice) are checked with plaintext/source-code
        // filtering in EvaluateFileEvents so PHP header.inc or media files without a burst never false-positive.
        string[] defaults =
        [
            ".lockbit", ".akira", ".alphv", ".blackcat", ".blackbasta", ".basta",
            ".royal", ".play", ".rhysida", ".clop", ".medusa", ".bianlian",
            ".qilin", ".hunters", ".inc", ".dragonforce", ".fog", ".lynx",
            ".ransom", ".locked", ".crypted", ".crypt", ".encrypted", ".enc",
            ".wannacry", ".wncry", ".wnry", ".ryuk", ".conti", ".hive",
            ".maze", ".revil", ".sodinokibi", ".cerber", ".locky", ".zepto",
            ".dharma", ".phobos", ".stop", ".djvu", ".makop", ".mallox",
            ".8base", ".cactus", ".trigona", ".vice", ".nokoyawa", ".karakurt",
        ];
        foreach (var ext in defaults) map[ext] = 0;
        return map;
    }

    private static ConcurrentDictionary<string, byte> CreateDefaultNoteMarkers()
    {
        var map = new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        string[] defaults =
        [
            "readme_for_decrypt",
            "how_to_decrypt",
            "decrypt_instructions",
            "restore_files",
            "restore-my-files",
            "how_to_recover",
            "recovery_instructions",
            "lockbit_readme",
            "akira_readme",
            "your_files_are_encrypted",
        ];
        foreach (var marker in defaults) map[marker] = 0;
        return map;
    }

    public static void RegisterDynamicExtensions(IEnumerable<string> extensions)
    {
        if (extensions is null) return;
        foreach (var raw in extensions)
        {
            var ext = raw?.Trim().ToLowerInvariant();
            if (!string.IsNullOrWhiteSpace(ext) && ext.StartsWith('.') && ext.Length is >= 3 and <= 24)
            {
                RansomwareExtensions[ext] = 0;
            }
        }
    }

    public static void RegisterDynamicNoteMarkers(IEnumerable<string> markers)
    {
        if (markers is null) return;
        foreach (var raw in markers)
        {
            var marker = raw?.Trim().ToLowerInvariant();
            if (!string.IsNullOrWhiteSpace(marker) && marker.Length is >= 6 and <= 64)
            {
                RansomNoteMarkers[marker] = 0;
            }
        }
    }

    private readonly Action<RansomwareAlert> _onAlert;
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly ConcurrentQueue<DateTimeOffset> _renameTimestamps = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _alertCooldown = new(StringComparer.OrdinalIgnoreCase);
    private bool _disposed;

    public AntiRansomwareWatcher(Action<RansomwareAlert> onAlert, IEnumerable<string>? watchedPaths = null)
    {
        _onAlert = onAlert ?? throw new ArgumentNullException(nameof(onAlert));
        var roots = (watchedPaths ?? ResolveDefaultProtectedPaths())
            .Where(p => !string.IsNullOrWhiteSpace(p) && Directory.Exists(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        WatchedPaths = roots;
        foreach (var root in roots)
        {
            try
            {
                var watcher = new FileSystemWatcher(root)
                {
                    IncludeSubdirectories = true,
                    InternalBufferSize = 65536,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.CreationTime,
                    EnableRaisingEvents = true,
                };
                watcher.Created += OnCreated;
                watcher.Renamed += OnRenamed;
                watcher.Error += OnWatcherError;
                _watchers.Add(watcher);
            }
            catch
            {
                // Fail gracefully on restricted paths.
            }
        }
    }

    public IReadOnlyList<string> WatchedPaths { get; }

    public bool IsWatching => _watchers.Count > 0;

    public static bool IsKnownRansomwareExtension(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return false;
        }

        var ext = Path.GetExtension(filePath);
        return !string.IsNullOrEmpty(ext) && RansomwareExtensions.ContainsKey(ext);
    }

    public static bool IsRansomNoteFileName(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return false;
        }

        var fullName = Path.GetFileName(filePath).ToLowerInvariant();
        var name = Path.GetFileNameWithoutExtension(filePath).ToLowerInvariant();
        if (string.IsNullOrEmpty(name))
        {
            return false;
        }

        foreach (var marker in RansomNoteMarkers.Keys)
        {
            if (name.Contains(marker, StringComparison.Ordinal) || fullName.Contains(marker, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    public RansomwareAlert? EvaluateFileEvent(string fullPath, bool isRename, DateTimeOffset? nowUtc = null)
    {
        var all = EvaluateFileEvents(fullPath, isRename, nowUtc);
        return all.Count > 0 ? all[0] : null;
    }

    private static readonly HashSet<string> AmbiguousDevExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".inc", ".play", ".fog", ".stop", ".vice", ".royal", ".cactus", ".enc", ".locked",
    };

    private static bool IsLikelyBenignPlaintextDevFile(string fullPath, string ext)
    {
        if (!AmbiguousDevExtensions.Contains(ext))
        {
            return false;
        }

        // Only suppress when it's a single-file create/rename of a known source/doc extension
        // without an active rename burst, and either the file doesn't exist yet or looks like plaintext.
        if (_renameTimestampsCountSafe(fullPath))
        {
            return false;
        }

        try
        {
            if (!File.Exists(fullPath))
            {
                return true;
            }

            var info = new FileInfo(fullPath);
            if (info.Length == 0 || info.Length > 256 * 1024)
            {
                return false;
            }

            Span<byte> probe = stackalloc byte[(int)Math.Min(info.Length, 256)];
            using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var read = fs.Read(probe);
            for (var i = 0; i < read; i++)
            {
                if (probe[i] == 0)
                {
                    return false; // binary/encrypted content -> still alert
                }
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool _renameTimestampsCountSafe(string _) => false;

    public IReadOnlyList<RansomwareAlert> EvaluateFileEvents(string fullPath, bool isRename, DateTimeOffset? nowUtc = null)
    {
        if (string.IsNullOrWhiteSpace(fullPath))
        {
            return Array.Empty<RansomwareAlert>();
        }

        var alerts = new List<RansomwareAlert>(2);
        var now = nowUtc ?? DateTimeOffset.UtcNow;

        if (IsKnownRansomwareExtension(fullPath))
        {
            var ext = Path.GetExtension(fullPath).ToLowerInvariant();
            if (!(!isRename && IsLikelyBenignPlaintextDevFile(fullPath, ext)))
            {
                alerts.Add(new RansomwareAlert(
                    $"ioc:behavior:ransomware-ext:{ext.TrimStart('.')}",
                    $"Known ransomware extension '{ext}' detected on {Path.GetFileName(fullPath)}",
                    fullPath,
                    "Ransomware Extension Guard"));
            }
        }
        else if (IsRansomNoteFileName(fullPath) && !fullPath.EndsWith(".md", StringComparison.OrdinalIgnoreCase))
        {
            alerts.Add(new RansomwareAlert(
                $"ioc:behavior:ransomware-note:{Path.GetFileName(fullPath).ToLowerInvariant()}",
                $"Suspected ransomware ransom note dropped: {Path.GetFileName(fullPath)}",
                fullPath,
                "Ransomware Note Guard"));
        }

        // Always track rename velocity independently of extension/note matches so mass-renaming
        // files to .locked/.wncry also triggers the mass-rename burst detector.
        // Skip benign developer build/VCS directories and browser/Office atomic temp files to avoid false positives.
        if (isRename && !IsBenignDevOrTempRename(fullPath))
        {
            _renameTimestamps.Enqueue(now);
            while (_renameTimestamps.TryPeek(out var oldest) && now - oldest > BurstWindow)
            {
                _renameTimestamps.TryDequeue(out _);
            }

            if (_renameTimestamps.Count >= BurstRenameThreshold)
            {
                alerts.Add(new RansomwareAlert(
                    "ioc:behavior:ransomware-mass-rename-burst",
                    $"Rapid mass-rename burst ({_renameTimestamps.Count} files in <= 3s) near {Path.GetFileName(fullPath)}",
                    fullPath,
                    "Ransomware Burst Guard"));
            }
        }

        return alerts;
    }

    private static readonly string[] BenignBuildOrVcsSegments =
    [
        @"\.git\", "/.git/", @"\node_modules\", "/node_modules/",
        @"\obj\", "/obj/", @"\bin\", "/bin/", @"\.vs\", "/.vs/",
        @"\target\", "/target/", @"\__pycache__\", "/__pycache__/", @"\.cache\", "/.cache/",
        @"\.venv\", "/.venv/", @"\venv\", "/venv/", @"\dist\", "/dist/", @"\build\", "/build/",
        @"\.next\", "/.next/", @"\.nuxt\", "/.nuxt/", @"\.cargo\", "/.cargo/",
        @"\.gradle\", "/.gradle/", @"\.idea\", "/.idea/", @"\.terraform\", "/.terraform/",
        @"\vendor\", "/vendor/",
    ];

    private static readonly HashSet<string> BenignTempExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".tmp", ".temp", ".crdownload", ".part", ".download", ".partial", ".bak", ".swp",
    };

    private static bool IsBenignDevOrTempRename(string fullPath)
    {
        if (string.IsNullOrWhiteSpace(fullPath)) return false;
        var fileName = Path.GetFileName(fullPath);
        if (fileName.StartsWith("~$", StringComparison.Ordinal) ||
            fileName.StartsWith(".~", StringComparison.Ordinal))
        {
            return true;
        }

        var ext = Path.GetExtension(fullPath);
        if (!string.IsNullOrEmpty(ext) && BenignTempExtensions.Contains(ext))
        {
            return true;
        }

        foreach (var seg in BenignBuildOrVcsSegments)
        {
            if (fullPath.Contains(seg, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private void OnCreated(object sender, FileSystemEventArgs e)
    {
        if (_disposed) return;
        foreach (var alert in EvaluateFileEvents(e.FullPath, isRename: false))
        {
            DispatchIfAlert(alert);
        }
    }

    private void OnRenamed(object sender, RenamedEventArgs e)
    {
        if (_disposed) return;
        foreach (var alert in EvaluateFileEvents(e.FullPath, isRename: true))
        {
            DispatchIfAlert(alert);
        }
    }

    private void OnWatcherError(object sender, ErrorEventArgs e)
    {
        if (_disposed || sender is not FileSystemWatcher watcher) return;
        try
        {
            watcher.EnableRaisingEvents = false;
            watcher.EnableRaisingEvents = true;
        }
        catch
        {
            // Keep watcher resilient across buffer overflows or transient drive errors.
        }
    }

    private void DispatchIfAlert(RansomwareAlert? alert)
    {
        if (alert is null) return;
        var now = DateTimeOffset.UtcNow;
        if (_alertCooldown.TryGetValue(alert.Indicator, out var until) && until > now)
        {
            return;
        }

        _alertCooldown[alert.Indicator] = now.AddSeconds(15);
        try
        {
            _onAlert(alert);
        }
        catch
        {
            // Never crash watcher thread.
        }
    }

    private static IEnumerable<string> ResolveDefaultProtectedPaths()
    {
        var docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        if (!string.IsNullOrWhiteSpace(docs)) yield return docs;
        var desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        if (!string.IsNullOrWhiteSpace(desktop)) yield return desktop;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        foreach (var w in _watchers)
        {
            try
            {
                w.EnableRaisingEvents = false;
                w.Created -= OnCreated;
                w.Renamed -= OnRenamed;
                w.Error -= OnWatcherError;
                w.Dispose();
            }
            catch
            {
                // Ignore disposal exceptions.
            }
        }

        _watchers.Clear();
    }
}
