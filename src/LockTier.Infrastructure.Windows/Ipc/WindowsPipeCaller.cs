// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using LockTier.Service.Hosting.Ipc;
using Microsoft.Win32.SafeHandles;

namespace LockTier.Infrastructure.Windows.Ipc;

/// <summary>
/// The caller identity of a client of the Windows named pipe. Write access is granted only to
/// verified LockTier client executables in the same installation directory (and matching the pinned
/// SHA-256 manifest in ProgramData when present), so arbitrary same-user processes — including
/// local AI agents or binaries planted in C:\Users\Public — receive read-only access on the pipe.
/// </summary>
public static class WindowsPipeCaller
{
    private const string ReadOnlyPeerReason =
        "Write commands on the LockTier service pipe require the installed, hash-verified LockTier client executable; same-user processes have restricted access.";

    private const string PrivateReadPeerReason =
        "Private telemetry and history queries on the LockTier service pipe require the installed, hash-verified LockTier client executable or an elevated Administrator.";

    private static readonly HashSet<string> AuthorizedClientFileNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "LockTier.Desktop.exe",
        "LockTier.Desktop.Avalonia.Windows.exe",
        "LockTier.Setup.exe",
        "LockTier-Setup.exe",
        "LockTier.Service.exe",
        "LockTier.McpGuard.exe",
    };

    private static readonly HashSet<string> DisallowedProfileNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Public",
        "Default",
        "Default User",
        "All Users",
    };

    private static readonly string DefaultTrustedClientsManifestPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "LockTier",
        "trusted-clients.json");

    /// <summary>
    /// Stable on-disk fingerprint of a pinned client executable: NTFS volume serial + file index +
    /// MFT change time. A rename/replacement of a running executable (which leaves the client
    /// process image path unchanged) changes both the file index and the change time, so a hash
    /// check on the path alone can be satisfied by restoring the legitimate file after launch.
    /// </summary>
    public static string? TryGetFilePinningFingerprint(string path)
    {
        try
        {
            using var handle = CreateFileW(
                path,
                0x80, // FILE_READ_ATTRIBUTES
                FileShare.ReadWrite | FileShare.Delete,
                IntPtr.Zero,
                FileMode.Open,
                FileOptions.None,
                IntPtr.Zero);
            if (handle.IsInvalid)
            {
                return null;
            }

            if (!GetFileInformationByHandle(handle, out var basic))
            {
                return null;
            }

            var info = new FILE_BASIC_INFO();
            if (!GetFileInformationByHandleEx(handle, 0, ref info, (uint)Marshal.SizeOf<FILE_BASIC_INFO>()))
            {
                return null;
            }

            return $"{basic.VolumeSerialNumber:X8}:{basic.FileIndexHigh:X8}{basic.FileIndexLow:X8}:{info.LastWriteTime}";
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME
    {
        public uint Low;
        public uint High;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BY_HANDLE_FILE_INFORMATION
    {
        public uint FileAttributes;
        public FILETIME CreationTime;
        public FILETIME LastAccessTime;
        public FILETIME LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILE_BASIC_INFO
    {
        public long CreationTime;
        public long LastAccessTime;
        public long LastWriteTime;
        public long ChangeTime;
        public uint FileAttributes;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string fileName,
        uint desiredAccess,
        FileShare shareMode,
        IntPtr securityAttributes,
        FileMode creationDisposition,
        FileOptions flagsAndAttributes,
        IntPtr templateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(
        SafeFileHandle file,
        out BY_HANDLE_FILE_INFORMATION fileInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandleEx(
        SafeFileHandle file,
        int fileInformationClass,
        ref FILE_BASIC_INFO fileInformation,
        uint bufferSize);

    /// <summary>
    /// Full-access caller for the SID the pipe has already authenticated. <paramref name="sid"/>
    /// becomes the audit-trail actor unchanged.
    /// </summary>
    public static IpcCaller Authenticated(string sid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sid);
        return new IpcCaller(sid, CanWrite: true, WriteDenialReason: null, CanReadPrivate: true, ReadDenialReason: null);
    }

    /// <summary>
    /// Builds the caller capability from the peer's SID, executable image path, and elevation state.
    /// Verified LockTier executables in the service installation directory (matching the pinned SHA-256
    /// manifest in ProgramData when present) and elevated Administrator processes receive write access;
    /// non-elevated same-user processes (including AI agents) are restricted to read-only commands.
    /// </summary>
    public static IpcCaller ForPeer(
        string sid,
        string? clientImagePath,
        string? serviceDirectory,
        bool isElevatedAdmin = false) =>
        ForPeer(sid, clientImagePath, serviceDirectory, isElevatedAdmin, DefaultTrustedClientsManifestPath);

    internal static IpcCaller ForPeer(
        string sid,
        string? clientImagePath,
        string? serviceDirectory,
        bool isElevatedAdmin,
        string? trustedClientsManifestPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sid);
        var canWrite = isElevatedAdmin || IsAuthorizedWriteClient(clientImagePath, serviceDirectory, trustedClientsManifestPath);
        return new IpcCaller(
            sid,
            CanWrite: canWrite,
            WriteDenialReason: canWrite ? null : ReadOnlyPeerReason,
            CanReadPrivate: canWrite,
            ReadDenialReason: canWrite ? null : PrivateReadPeerReason);
    }

    internal static bool IsAuthorizedWriteClient(
        string? clientImagePath,
        string? serviceDirectory,
        string? trustedClientsManifestPath = null)
    {
        if (string.IsNullOrWhiteSpace(clientImagePath) || string.IsNullOrWhiteSpace(serviceDirectory))
        {
            return false;
        }

        string fullClientPath;
        string fullServiceDir;
        try
        {
            fullClientPath = Path.GetFullPath(clientImagePath);
            fullServiceDir = Path.GetFullPath(serviceDirectory)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        var fileName = Path.GetFileName(fullClientPath);
        var clientDir = Path.GetDirectoryName(fullClientPath)?
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        if (AuthorizedClientFileNames.Contains(fileName) &&
            (string.Equals(clientDir, fullServiceDir, StringComparison.OrdinalIgnoreCase) ||
             IsStandardLockTierInstallDirectory(clientDir)))
        {
            // When the SYSTEM-protected ProgramData hash manifest exists, require the peer image
            // SHA-256 to match the pinned hash for that client executable (H1 defense-in-depth).
            if (!VerifyPinnedClientHashIfPresent(fullClientPath, fileName, trustedClientsManifestPath))
            {
                return false;
            }

            return true;
        }

#if DEBUG
        // Allow in-process test hosts (testhost.exe / dotnet.exe) only in DEBUG builds when the
        // service itself is running outside protected Program Files / ProgramData directories.
        if (!IsProtectedInstallDirectory(fullServiceDir) &&
            (fileName.Equals("testhost.exe", StringComparison.OrdinalIgnoreCase) ||
             fileName.Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }
#endif

        return false;
    }

    private static bool VerifyPinnedClientHashIfPresent(
        string fullClientPath,
        string fileName,
        string? manifestPath)
    {
        if (string.IsNullOrWhiteSpace(manifestPath) || !File.Exists(manifestPath))
        {
            return true;
        }

        try
        {
            var json = File.ReadAllText(manifestPath);
            var hashes = JsonSerializer.Deserialize<Dictionary<string, string>>(json);
            if (hashes is null || hashes.Count == 0)
            {
                return true;
            }

            string? expectedHex = null;
            foreach (var pair in hashes)
            {
                if (string.Equals(pair.Key, fileName, StringComparison.OrdinalIgnoreCase))
                {
                    expectedHex = pair.Value?.Trim();
                    break;
                }
            }

            if (string.IsNullOrWhiteSpace(expectedHex))
            {
                // Executable is in the protected Program Files directory (admin-only ACL),
                // or no pin was recorded for this specific companion binary.
                var clientDir = Path.GetDirectoryName(fullClientPath);
                return !string.IsNullOrWhiteSpace(clientDir) && IsProtectedInstallDirectory(clientDir);
            }

            if (!File.Exists(fullClientPath))
            {
                return false;
            }

            byte[] actualBytes;
            using (var stream = new FileStream(fullClientPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                actualBytes = SHA256.HashData(stream);
            }

            var expectedBytes = Convert.FromHexString(expectedHex);
            if (!CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes))
            {
                return false;
            }

            // H1 follow-up: the hash check above opens the file currently at the reported image
            // path. QueryFullProcessImageNameW keeps returning the original path of a running
            // executable even after it is renamed, so a same-user process can launch arbitrary code
            // from this path, rename itself away, restore the genuine file at the path, and pass
            // the hash check. When the installer pinned a file fingerprint (#pin), require the
            // on-disk inode/change-time to still be the pinned one.
            string? expectedPin = null;
            foreach (var pair in hashes)
            {
                if (string.Equals(pair.Key, fileName + "#pin", StringComparison.OrdinalIgnoreCase))
                {
                    expectedPin = pair.Value?.Trim();
                    break;
                }
            }

            if (!string.IsNullOrWhiteSpace(expectedPin))
            {
                var actualPin = TryGetFilePinningFingerprint(fullClientPath);
                if (string.IsNullOrWhiteSpace(actualPin) ||
                    !string.Equals(actualPin, expectedPin, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }

            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException or FormatException)
        {
            return false;
        }
    }

    private static bool IsStandardLockTierInstallDirectory(string? clientDir)
    {
        if (string.IsNullOrWhiteSpace(clientDir))
        {
            return false;
        }

        // Machine-wide Program Files\LockTier (and Service subfolder).
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrWhiteSpace(programFiles))
        {
            var pfLockTier = Path.Combine(programFiles, "LockTier");
            var pfLockTierService = Path.Combine(pfLockTier, "Service");
            if (string.Equals(clientDir, pfLockTier, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(clientDir, pfLockTierService, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        // Standard per-user install location: <Drive>:\Users\<single-user>\AppData\Local\Programs\LockTier
        // Reject shared/public profiles (e.g. C:\Users\Public) which are world-writable.
        var normalized = clientDir.Replace(Path.AltDirectorySeparatorChar, Path.DirectorySeparatorChar);
        var parts = normalized.Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries);
        return parts.Length == 7 &&
               parts[0].Length == 2 &&
               parts[0][1] == ':' &&
               parts[1].Equals("Users", StringComparison.OrdinalIgnoreCase) &&
               !string.IsNullOrWhiteSpace(parts[2]) &&
               !DisallowedProfileNames.Contains(parts[2]) &&
               parts[3].Equals("AppData", StringComparison.OrdinalIgnoreCase) &&
               parts[4].Equals("Local", StringComparison.OrdinalIgnoreCase) &&
               parts[5].Equals("Programs", StringComparison.OrdinalIgnoreCase) &&
               parts[6].Equals("LockTier", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsProtectedInstallDirectory(string directory)
    {
        foreach (var special in new[]
        {
            Environment.SpecialFolder.ProgramFiles,
            Environment.SpecialFolder.ProgramFilesX86,
            Environment.SpecialFolder.CommonApplicationData,
        })
        {
            var root = Environment.GetFolderPath(special);
            if (!string.IsNullOrWhiteSpace(root) &&
                directory.StartsWith(
                    root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar,
                    StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
