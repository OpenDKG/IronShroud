// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using Ironshroud.Service.Hosting.Ipc;

namespace Ironshroud.Infrastructure.Windows.Ipc;

/// <summary>
/// The caller identity of a client of the Windows named pipe. Write access is granted only to
/// verified Ironshroud client executables in the same installation directory (and matching the pinned
/// SHA-256 manifest in ProgramData when present), so arbitrary same-user processes — including
/// local AI agents or binaries planted in C:\Users\Public — receive read-only access on the pipe.
/// </summary>
public static class WindowsPipeCaller
{
    private const string ReadOnlyPeerReason =
        "Write commands on the Ironshroud service pipe require the installed, hash-verified Ironshroud client executable; same-user processes have restricted access.";

    private const string PrivateReadPeerReason =
        "Private telemetry and history queries on the Ironshroud service pipe require the installed, hash-verified Ironshroud client executable or an elevated Administrator.";

    private static readonly HashSet<string> AuthorizedClientFileNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Ironshroud.Desktop.exe",
        "Ironshroud.Desktop.Avalonia.Windows.exe",
        "Ironshroud.Setup.exe",
        "Ironshroud-Setup.exe",
        "Ironshroud.Service.exe",
        "Ironshroud.McpGuard.exe",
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
        "Ironshroud",
        "trusted-clients.json");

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
    /// Verified Ironshroud executables in the service installation directory (matching the pinned SHA-256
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
             IsStandardIronshroudInstallDirectory(clientDir)))
        {
            // When the SYSTEM-protected ProgramData hash manifest exists, require the peer image
            // SHA-256 to match the pinned hash for that client executable (H1 defense-in-depth).
            if (!VerifyPinnedClientHashIfPresent(fullClientPath, fileName, trustedClientsManifestPath))
            {
                return false;
            }

            return true;
        }

        // Allow in-process test hosts (testhost.exe / dotnet.exe) only when the service itself is
        // running outside protected Program Files / ProgramData installation directories.
        if (!IsProtectedInstallDirectory(fullServiceDir) &&
            (fileName.Equals("testhost.exe", StringComparison.OrdinalIgnoreCase) ||
             fileName.Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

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
            using (var stream = new FileStream(fullClientPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                actualBytes = SHA256.HashData(stream);
            }

            var expectedBytes = Convert.FromHexString(expectedHex);
            return CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException or FormatException)
        {
            return false;
        }
    }

    private static bool IsStandardIronshroudInstallDirectory(string? clientDir)
    {
        if (string.IsNullOrWhiteSpace(clientDir))
        {
            return false;
        }

        // Machine-wide Program Files\Ironshroud (and Service subfolder).
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrWhiteSpace(programFiles))
        {
            var pfIronshroud = Path.Combine(programFiles, "Ironshroud");
            var pfIronshroudService = Path.Combine(pfIronshroud, "Service");
            if (string.Equals(clientDir, pfIronshroud, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(clientDir, pfIronshroudService, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        // Standard per-user install location: <Drive>:\Users\<single-user>\AppData\Local\Programs\Ironshroud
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
               parts[6].Equals("Ironshroud", StringComparison.OrdinalIgnoreCase);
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
