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

    private static volatile Func<bool>? _serviceOfflineCheck;

    /// <summary>
    /// Test-only seam for redirecting the default <c>locktierguard-mode.json</c> lookup so tests can
    /// verify override-to-default fallback without touching the real user profile.
    /// </summary>
    internal static Func<string>? DefaultConfigPathOverrideForTests { get; set; }

    /// <summary>
    /// Registers an optional machine-wide MDM policy callback (wired by <c>LockTier.Core</c>
    /// module initialization) so every client consulting <see cref="IsActive"/> automatically
    /// honors Enterprise <c>ForceStrictOffline</c>.
    /// </summary>
    public static void RegisterManagedPolicyOfflineCheck(Func<bool>? check) =>
        _managedPolicyOfflineCheck = check;

    /// <summary>
    /// Registers an optional service-side offline check (wired by <c>LockTier.Service</c>) so a
    /// background SYSTEM/root daemon honors the interactive user's Strict Offline Mode toggle and
    /// machine-wide <c>service-offline-mode.json</c>.
    /// </summary>
    public static void RegisterServiceOfflineCheck(Func<bool>? check) =>
        _serviceOfflineCheck = check;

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

        var serviceCheck = _serviceOfflineCheck;
        if (serviceCheck is not null)
        {
            try
            {
                if (serviceCheck())
                {
                    return true;
                }
            }
            catch
            {
                return true;
            }
        }

        try
        {
            var overrideConfigured = !string.IsNullOrWhiteSpace(
                Environment.GetEnvironmentVariable(ConfigPathEnvVariable));
            var path = ResolveConfigPath();
            if (TryReadOfflineMode(path, out var active))
            {
                return active;
            }

            // Parity with LockTierGuardModeStore: when LOCKTIER_OFFLINE_CONFIG is set but the file is
            // missing or has no explicit "offlineMode" boolean, honor the default locktierguard-mode.json.
            if (overrideConfigured && TryReadOfflineMode(ResolveDefaultConfigPath(), out active))
            {
                return active;
            }

            return false;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            // An existing config that cannot be read or parsed must fail closed: silently
            // returning false would re-enable egress while offline mode was configured.
            return true;
        }
    }

    private static bool TryReadOfflineMode(string path, out bool active)
    {
        active = false;
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            return false;
        }

        using var document = JsonDocument.Parse(File.ReadAllText(path));
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            // Mirror LockTierGuardModeStore: a structurally invalid config fails closed.
            throw new JsonException("Strict offline mode config root must be a JSON object.");
        }

        if (root.TryGetProperty("offlineMode", out var offlineMode) &&
            offlineMode.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            active = offlineMode.GetBoolean();
            return true;
        }

        return false;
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

        return ResolveDefaultConfigPath();
    }

    internal static string ResolveDefaultConfigPath()
    {
        var testOverride = DefaultConfigPathOverrideForTests?.Invoke();
        if (!string.IsNullOrWhiteSpace(testOverride))
        {
            return testOverride;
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
