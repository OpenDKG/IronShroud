// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using LockTier.Core;

namespace LockTier.Presentation;

/// <summary>
/// Cross-platform (Windows, macOS, Linux) persistence for LockTierGuard's
/// system-wide threat intelligence mode (<c>audit</c> or <c>block</c>).
/// Separate from Blackbox AI Agent Protection.
/// </summary>
public sealed class LockTierGuardModeStore
{
    public const string DefaultRelayBaseUrl = "https://guard.opendkg.org";
    public const string AuditMode = "audit";
    public const string BlockMode = "block";

    public LockTierGuardModeStore(string? localAppData = null)
    {
        var baseDir = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(baseDir))
        {
            baseDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                ".local",
                "share");
        }

        ConfigPath = Path.Combine(baseDir, "LockTier", "locktierguard-mode.json");
    }

    public string ConfigPath { get; }

    /// <summary>
    /// Test-only seam for simulating machine-wide MDM policy without writing to ProgramData.
    /// Production always loads the real managed policy from the machine path.
    /// </summary>
    internal static Func<EnterpriseManagedPolicy>? ManagedPolicyLoaderForTests
    {
        get => StrictOfflineManagedPolicyBridge.ManagedPolicyLoaderForTests;
        set => StrictOfflineManagedPolicyBridge.ManagedPolicyLoaderForTests = value;
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, (long Ticks, long Length, string Mode, bool? Offline)> FileCache =
        new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

    public static void InvalidateCache() => FileCache.Clear();

    private static (string Mode, bool? Offline) ReadConfigFromFileCached(string path)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return (AuditMode, null);
            }

            var info = new FileInfo(path);
            if (!info.Exists)
            {
                FileCache.TryRemove(path, out _);
                return (AuditMode, null);
            }

            var ticks = info.LastWriteTimeUtc.Ticks;
            var length = info.Length;
            if (FileCache.TryGetValue(path, out var cached) &&
                cached.Ticks == ticks &&
                cached.Length == length)
            {
                return (cached.Mode, cached.Offline);
            }

            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            var parsedMode = AuditMode;
            if (doc.RootElement.TryGetProperty("mode", out var modeProp))
            {
                var value = (modeProp.GetString() ?? string.Empty).Trim().ToLowerInvariant();
                if (value is AuditMode or BlockMode)
                {
                    parsedMode = value;
                }
            }

            bool? parsedOffline = null;
            if (doc.RootElement.TryGetProperty("offlineMode", out var offProp) &&
                offProp.ValueKind is JsonValueKind.True or JsonValueKind.False)
            {
                parsedOffline = offProp.GetBoolean();
            }

            FileCache[path] = (ticks, length, parsedMode, parsedOffline);
            return (parsedMode, parsedOffline);
        }
        catch
        {
            // Fail closed when an existing mode file is corrupt/truncated.
            FileCache.TryRemove(path, out _);
            return (AuditMode, true);
        }
    }

    public string GetMode()
    {
        var managedPolicy = StrictOfflineManagedPolicyBridge.LoadEffectivePolicy();
        if (managedPolicy.IsEnforced && managedPolicy.LockProtectionOn)
        {
            return BlockMode;
        }

        return ReadConfigFromFileCached(ConfigPath).Mode;
    }

    public bool GetOfflineMode()
    {
        if (IsOfflineEnvActive())
        {
            return true;
        }

        var managedPolicy = StrictOfflineManagedPolicyBridge.LoadEffectivePolicy();
        if (managedPolicy.IsEnforced && managedPolicy.ForceStrictOffline)
        {
            return true;
        }

        // Strict Offline Mode may be supplied by an alternative config file path
        // (LOCKTIER_OFFLINE_CONFIG) for portable/test deployments; honor it before the
        // default locktierguard-mode.json so gateway/scanners see the same offline state.
        var overrideConfigPath = Environment.GetEnvironmentVariable("LOCKTIER_OFFLINE_CONFIG");
        if (!string.IsNullOrWhiteSpace(overrideConfigPath))
        {
            var overrideMode = ReadOfflineModeFromFile(overrideConfigPath.Trim());
            if (overrideMode.HasValue)
            {
                return overrideMode.Value;
            }
        }

        return ReadOfflineModeFromFile(ConfigPath) ?? false;
    }

    private static bool? ReadOfflineModeFromFile(string path) =>
        ReadConfigFromFileCached(path).Offline;

    public static bool IsOfflineEnvActive()
    {
        var env = Environment.GetEnvironmentVariable("LOCKTIER_OFFLINE");
        return string.Equals(env, "1", StringComparison.Ordinal) ||
               string.Equals(env, "true", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsStrictOfflineActive(string? localAppData = null) =>
        new LockTierGuardModeStore(localAppData).GetOfflineMode();

    /// <summary>
    /// Removes the legacy <c>anon-node-id.txt</c> file left behind by installations prior to v2.2.2.
    /// LockTier never reads, generates, or transmits any persistent node/machine identifier.
    /// </summary>
    public static bool TryPurgeLegacyNodeIdFile(string? localAppData = null)
    {
        try
        {
            var baseDir = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(baseDir))
            {
                return false;
            }

            var legacyPath = Path.Combine(baseDir, "LockTier", "anon-node-id.txt");
            if (!File.Exists(legacyPath))
            {
                return false;
            }

            File.Delete(legacyPath);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public bool SetOfflineMode(bool offline)
    {
        return SaveConfig(GetMode(), offline);
    }

    public bool SetMode(string mode)
    {
        var normalized = (mode ?? string.Empty).Trim().ToLowerInvariant();
        if (normalized is not (AuditMode or BlockMode))
        {
            return false;
        }

        return SaveConfig(normalized, GetOfflineMode());
    }

    private bool SaveConfig(string mode, bool offlineMode)
    {
        string? tempPath = null;
        try
        {
            var dir = Path.GetDirectoryName(ConfigPath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                if (StorageSafety.IsReparsePointInPath(dir))
                {
                    return false;
                }

                Directory.CreateDirectory(dir);
            }

            if (File.Exists(ConfigPath) && StorageSafety.IsReparsePointInPath(ConfigPath))
            {
                return false;
            }

            var json = JsonSerializer.Serialize(new
            {
                mode,
                offlineMode,
                updatedUtc = DateTimeOffset.UtcNow.ToString("O"),
            });
            tempPath = ConfigPath + $".{Guid.NewGuid():N}.tmp";
            File.WriteAllText(tempPath, json + "\n", new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(tempPath, ConfigPath, overwrite: true);
            tempPath = null;
            FileCache.TryRemove(ConfigPath, out _);
            return true;
        }
        catch
        {
            if (!string.IsNullOrWhiteSpace(tempPath))
            {
                try { File.Delete(tempPath); } catch { }
            }

            return false;
        }
    }

    public string BuildGraphUrl(string? baseUrl = null)
    {
        var raw = (baseUrl
            ?? Environment.GetEnvironmentVariable("LOCKTIER_GUARD_URL")
            ?? Environment.GetEnvironmentVariable("LOCKTIER_GUARD_RELAY_URL")
            ?? DefaultRelayBaseUrl).Trim().TrimEnd('/');
        var mode = GetMode();
        return $"{raw}/graph?mode={mode}";
    }
}
