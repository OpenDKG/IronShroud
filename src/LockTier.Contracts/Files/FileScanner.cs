// SPDX-License-Identifier: GPL-3.0-or-later
using System.Security.Cryptography;

namespace LockTier.Contracts.Files;

/// <summary>Computes SHA-256 for a local file. No bytes leave the process.</summary>
public static class FileHasher
{
    public const long DefaultMaxFileBytes = 64L * 1024 * 1024;

    public static async Task<string> ComputeSha256Async(string path, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        await using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 81920,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        var hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
        return Convert.ToHexString(hash);
    }
}

public sealed record FileScanEntry(
    string Path,
    long SizeBytes,
    string? Sha256,
    string? SkippedReason);

/// <summary>
/// Bounded local folder scan. It hashes regular files, skips reparse points and files over the
/// limit, and never uploads, deletes or quarantines anything.
/// </summary>
public sealed class FileScanner
{
    public const int DefaultMaxFiles = 200;
    private const int MaxDirectoriesPerScan = 4096;

    /// <summary>
    /// Rejects UNC/network, DOS device, extended-length, NTFS alternate-data-stream,
    /// reserved-device and symlink/junction paths before any filesystem I/O is attempted.
    /// Prevents local-only drag-and-drop hashing from triggering SMB/NTLM authentication.
    /// </summary>
    public static bool IsSafeLocalPath(string? rawPath, out string? rejectionReason)
    {
        rejectionReason = null;
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            rejectionReason = "empty path rejected";
            return false;
        }

        var path = rawPath.Trim();
        if (path.Any(ch => ch < 0x20 || ch == 0x7F))
        {
            rejectionReason = "control characters in path rejected";
            return false;
        }

        try
        {
            if (OperatingSystem.IsWindows())
            {
                if (path.StartsWith(@"\\", StringComparison.Ordinal) ||
                    path.StartsWith("//", StringComparison.Ordinal))
                {
                    rejectionReason = "UNC/network or device path rejected";
                    return false;
                }

                if (path.Length < 3 ||
                    !char.IsAsciiLetter(path[0]) ||
                    path[1] != ':' ||
                    (path[2] != '\\' && path[2] != '/'))
                {
                    rejectionReason = "non-local absolute drive path rejected";
                    return false;
                }

                if (path.IndexOf(':', 2) >= 0)
                {
                    rejectionReason = "NTFS alternate data stream path rejected";
                    return false;
                }

                var fullPath = Path.GetFullPath(path);
                var segments = fullPath.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
                foreach (var segment in segments)
                {
                    if (segment.Length == 2 && segment[1] == ':')
                    {
                        continue;
                    }

                    var baseName = segment.Split('.')[0].TrimEnd(' ');
                    if (IsReservedWindowsDeviceName(baseName))
                    {
                        rejectionReason = "reserved DOS device path rejected";
                        return false;
                    }
                }

                var root = Path.GetPathRoot(fullPath);
                if (string.IsNullOrEmpty(root) ||
                    root.Length < 2 ||
                    !char.IsAsciiLetter(root[0]) ||
                    root[1] != ':')
                {
                    rejectionReason = "local drive root was not found";
                    return false;
                }

                var drive = new DriveInfo(root);
                if (drive.DriveType == DriveType.Network)
                {
                    rejectionReason = "mapped network drive path rejected";
                    return false;
                }

                if (HasReparsePointAncestor(fullPath))
                {
                    rejectionReason = "symlink/junction path rejected";
                    return false;
                }
            }
            else
            {
                if (!Path.IsPathFullyQualified(path) ||
                    path.StartsWith("//", StringComparison.Ordinal))
                {
                    rejectionReason = "non-local or UNC/network path rejected";
                    return false;
                }
            }

            return true;
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException or IOException or UnauthorizedAccessException)
        {
            rejectionReason = "invalid or inaccessible local path rejected";
            return false;
        }
    }

    private static bool IsReservedWindowsDeviceName(string name)
    {
        if (name.Length == 0)
        {
            return false;
        }

        if (name.Equals("CON", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("PRN", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("AUX", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("NUL", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (name.Length == 4 &&
            (name.StartsWith("COM", StringComparison.OrdinalIgnoreCase) ||
             name.StartsWith("LPT", StringComparison.OrdinalIgnoreCase)) &&
            name[3] is >= '1' and <= '9')
        {
            return true;
        }

        return false;
    }

    private static bool HasReparsePointAncestor(string fullPath)
    {
        try
        {
            var current = fullPath;
            while (!string.IsNullOrEmpty(current))
            {
                if (Directory.Exists(current) || File.Exists(current))
                {
                    if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    {
                        return true;
                    }
                }

                var parent = Path.GetDirectoryName(current);
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.Ordinal))
                {
                    break;
                }

                current = parent;
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return true;
        }

        return false;
    }

    public static async Task<IReadOnlyList<FileScanEntry>> ScanAsync(
        string root,
        int maxFiles = DefaultMaxFiles,
        long maxFileBytes = FileHasher.DefaultMaxFileBytes,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(root);
        if (!IsSafeLocalPath(root, out var rejectionReason))
        {
            throw new ArgumentException($"Folder path rejected: {rejectionReason}", nameof(root));
        }

        if (!Directory.Exists(root))
        {
            throw new DirectoryNotFoundException($"Folder not found: {root}");
        }

        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxFiles);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxFileBytes);

        var results = new List<FileScanEntry>();
        var pendingDirectories = new Stack<string>();
        pendingDirectories.Push(root);
        var visitedDirectories = 0;

        while (pendingDirectories.Count > 0 &&
               results.Count < maxFiles &&
               visitedDirectories < MaxDirectoriesPerScan)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var directory = pendingDirectories.Pop();
            if (!IsSafeLocalPath(directory, out _))
            {
                continue;
            }

            visitedDirectories++;
            try
            {
                foreach (var entry in Directory.EnumerateFileSystemEntries(directory))
                {
                    if (results.Count >= maxFiles)
                    {
                        break;
                    }

                    cancellationToken.ThrowIfCancellationRequested();
                    FileAttributes attributes;
                    try
                    {
                        attributes = File.GetAttributes(entry);
                    }
                    catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                    {
                        continue;
                    }

                    if ((attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }

                    if ((attributes & FileAttributes.Directory) != 0)
                    {
                        pendingDirectories.Push(entry);
                        continue;
                    }

                    long size;
                    try
                    {
                        size = new FileInfo(entry).Length;
                    }
                    catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                    {
                        results.Add(new FileScanEntry(entry, 0, null, "metadata unavailable"));
                        continue;
                    }

                    if (size > maxFileBytes)
                    {
                        results.Add(new FileScanEntry(entry, size, null, "larger than limit"));
                        continue;
                    }

                    try
                    {
                        var hash = await FileHasher.ComputeSha256Async(entry, cancellationToken).ConfigureAwait(false);
                        results.Add(new FileScanEntry(entry, size, hash, null));
                    }
                    catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                    {
                        results.Add(new FileScanEntry(entry, size, null, "unreadable"));
                    }
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
            {
                // Skip inaccessible/deleted directories and continue the bounded scan.
            }
        }

        return results;
    }
}
