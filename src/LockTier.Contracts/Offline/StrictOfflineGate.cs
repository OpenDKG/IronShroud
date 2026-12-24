// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text.Json;

namespace LockTier.Contracts;

/// <summary>
/// Single source of truth for Strict Offline Mode across every layer (contracts clients, service
/// workers and the desktop app). Active when <c>LOCKTIER_OFFLINE=1/true</c> is set or when the
/// persisted <c>locktierguard-mode.json</c> carries <c>"offlineMode": true</c>.
/// <c>LOCKTIER_OFFLINE_CONFIG</c> may point at an alternative mode file (tests and portable runs).
/// </summary>
public static class StrictOfflineGate
{
    public const string OfflineEnvVariable = "LOCKTIER_OFFLINE";

    public const string ConfigPathEnvVariable = "LOCKTIER_OFFLINE_CONFIG";

    private static volatile Func<bool>? _managedPolicyOfflineCheck;

    /// <summary>
    /// Registers an optional machine-wide MDM policy callback (wired by <c>LockTier.Core</c>
    /// module initialization) so every client consulting <see cref="IsActive"/> automatically
    /// honors Enterprise <c>ForceStrictOffline</c>.
    /// </summary>
    public static void RegisterManagedPolicyOfflineCheck(Func<bool>? check) =>
        _managedPolicyOfflineCheck = check;

    public static bool IsActive()
    {
        if (IsEnvActive())
        {
            return true;
        }

        var managedCheck = _managedPolicyOfflineCheck;
        if (managedCheck is not null)
        {
            try
            {
                if (managedCheck())
                {
                    return true;
                }
            }
            catch
            {
                // Fail closed if the managed-policy probe fails unexpectedly.
                return true;
            }
        }

        try
        {
            var path = ResolveConfigPath();
            if (!File.Exists(path))
            {
                return false;
            }

            using var document = JsonDocument.Parse(File.ReadAllText(path));
            return document.RootElement.ValueKind == JsonValueKind.Object &&
                   document.RootElement.TryGetProperty("offlineMode", out var offlineMode) &&
                   offlineMode.ValueKind == JsonValueKind.True;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            // An existing config that cannot be read or parsed must fail closed: silently
            // returning false would re-enable egress while offline mode was configured.
            return true;
        }
    }

    public static bool IsEnvActive()
    {
        var env = Environment.GetEnvironmentVariable(OfflineEnvVariable);
        return string.Equals(env, "1", StringComparison.Ordinal) ||
               string.Equals(env, "true", StringComparison.OrdinalIgnoreCase);
    }

    public static string ResolveConfigPath()
    {
        var configured = Environment.GetEnvironmentVariable(ConfigPathEnvVariable);
        if (!string.IsNullOrWhiteSpace(configured))
        {
            return configured.Trim();
        }

        var baseDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(baseDir))
        {
            baseDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                ".local",
                "share");
        }

        return Path.Combine(baseDir, "LockTier", "locktierguard-mode.json");
    }
}
