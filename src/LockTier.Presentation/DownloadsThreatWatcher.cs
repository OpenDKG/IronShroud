// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.IO;
using System.Security.Cryptography;

namespace LockTier.Presentation;

/// <summary>
/// Lightweight cross-platform (Windows, macOS, Linux) realtime watcher for the user's
/// Downloads folder. Computes SHA-256 asynchronously for newly downloaded executables,
/// installers, scripts, and archives so LockTier can verify them against LockTierGuard's
/// local Bloom filter before the user launches them.
/// </summary>
public sealed class DownloadsThreatWatcher : IDisposable
{
    private const long MaxFileSizeBytes = 150L * 1024 * 1024; // Skip huge ISOs/installers > 150 MB

    private static readonly HashSet<string> WatchedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".msi", ".dll", ".com", ".bat", ".cmd", ".ps1", ".psm1", ".psd1", ".vbs", ".vbe",
        ".js", ".jse", ".wsf", ".wsh", ".scr", ".hta", ".lnk", ".cpl", ".msc", ".reg", ".jar",
        ".dmg", ".pkg", ".appimage", ".deb", ".rpm", ".sh", ".zip", ".7z", ".rar",
    };

    /// <summary>Standard EICAR anti-malware test file SHA-256 (68-byte standard test string).</summary>
    public const string EicarTestSha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

    private readonly Func<string, string, Task> _onFileHashed;
    private readonly ConcurrentDictionary<string, long> _versions = new(StringComparer.OrdinalIgnoreCase);
    private long _nextVersion;
    private readonly FileSystemWatcher? _watcher;
    private bool _disposed;

    public DownloadsThreatWatcher(Func<string, string, Task> onFileHashed, string? downloadsPath = null)
    {
        _onFileHashed = onFileHashed ?? throw new ArgumentNullException(nameof(onFileHashed));
        WatchedPath = ResolveDownloadsPath(downloadsPath);
        if (string.IsNullOrWhiteSpace(WatchedPath) || !Directory.Exists(WatchedPath))
        {
            return;
        }

        try
        {
            _watcher = new FileSystemWatcher(WatchedPath)
            {
                IncludeSubdirectories = false,
                InternalBufferSize = 65536,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.Size | NotifyFilters.LastWrite,
                EnableRaisingEvents = true,
            };
            _watcher.Created += OnFileEvent;
            _watcher.Changed += OnFileEvent;
            _watcher.Renamed += OnRenamedEvent;
            _watcher.Error += OnWatcherError;
            IsWatching = true;
        }
        catch
        {
            // Fail gracefully on restricted or headless environments.
            IsWatching = false;
        }
    }

    public string? WatchedPath { get; }

    public bool IsWatching { get; }

    public static bool IsWatchedFile(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        var ext = Path.GetExtension(path);
        if (string.IsNullOrEmpty(ext))
        {
            return false;
        }

        if (WatchedExtensions.Contains(ext))
        {
            return true;
        }

        // Also inspect tiny .txt files (<= 1 KB) so standard 68-byte EICAR test files are caught immediately.
        if (string.Equals(ext, ".txt", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var info = new FileInfo(path);
                return info.Exists && info.Length > 0 && info.Length <= 1024;
            }
            catch
            {
                return false;
            }
        }

        return false;
    }

    public static async Task<string?> ComputeSha256Async(string filePath, CancellationToken cancellationToken = default)
    {
        try
        {
            var info = new FileInfo(filePath);
            if (!info.Exists || info.Length == 0 || info.Length > MaxFileSizeBytes)
            {
                return null;
            }

            await using var stream = new FileStream(
                filePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: 65536,
                useAsync: true);
            var hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
            return Convert.ToHexStringLower(hash);
        }
        catch
        {
            return null;
        }
    }

    private void OnFileEvent(object sender, FileSystemEventArgs e) => ScheduleInspect(e.FullPath);

    private void OnRenamedEvent(object sender, RenamedEventArgs e) => ScheduleInspect(e.FullPath);

    private void OnWatcherError(object sender, ErrorEventArgs e)
    {
        if (_disposed || _watcher is null) return;
        try
        {
            _watcher.EnableRaisingEvents = false;
            _watcher.EnableRaisingEvents = true;
        }
        catch
        {
            // Keep downloads watcher resilient after internal buffer overflow.
        }
    }

    private void ScheduleInspect(string fullPath)
    {
        if (_disposed || !IsWatchedFile(fullPath))
        {
            return;
        }

        // Every Created/Changed/Renamed notification starts a new per-file generation so a
        // slow write (partial hash, then appended/modified bytes) or rename-away-and-back is
        // re-hashed after the stream settles. Superseded generations skip stale callbacks.
        var version = Interlocked.Increment(ref _nextVersion);
        _versions[fullPath] = version;
        if (_versions.Count > 512)
        {
            foreach (var pair in _versions)
            {
                if (pair.Value != version && _versions.TryGetValue(pair.Key, out var current) &&
                    current < version - 256)
                {
                    _versions.TryRemove(pair.Key, out _);
                }
            }
        }

        _ = Task.Run(async () =>
        {
            try
            {
                // Brief settle delay so browsers finish flushing/renaming the download.
                await Task.Delay(450).ConfigureAwait(false);
                if (_disposed || !IsCurrentVersion(fullPath, version))
                {
                    return;
                }

                var sha256 = await ComputeSha256Async(fullPath).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(sha256) && !_disposed && IsCurrentVersion(fullPath, version))
                {
                    await _onFileHashed(fullPath, sha256).ConfigureAwait(false);
                }
            }
            catch
            {
                // Never crash background watcher.
            }
        });
    }

    private bool IsCurrentVersion(string fullPath, long version) =>
        _versions.TryGetValue(fullPath, out var current) && current == version;

    private static string? ResolveDownloadsPath(string? overridePath)
    {
        if (!string.IsNullOrWhiteSpace(overridePath))
        {
            return overridePath;
        }

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return string.IsNullOrWhiteSpace(home) ? null : Path.Combine(home, "Downloads");
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        if (_watcher is not null)
        {
            _watcher.EnableRaisingEvents = false;
            _watcher.Created -= OnFileEvent;
            _watcher.Changed -= OnFileEvent;
            _watcher.Renamed -= OnRenamedEvent;
            _watcher.Error -= OnWatcherError;
            _watcher.Dispose();
        }
    }
}
