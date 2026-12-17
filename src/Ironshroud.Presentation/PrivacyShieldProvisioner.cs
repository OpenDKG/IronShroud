// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text.Json;
using Ironshroud.Contracts.Community;
using Ironshroud.Contracts.Ipc;
using Ironshroud.Contracts.Privacy;

namespace Ironshroud.Presentation;

/// <summary>
/// Applies the maximum-protection privacy preset for a complete install: Strict profile, every
/// category, every pinned public blocklist source, and the recommended community feed bundle. The
/// settings are written per user and pushed to the running service; community sharing stays off.
/// </summary>
public static class PrivacyShieldProvisioner
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
    };

    /// <summary>The settings a complete install uses.</summary>
    public static PrivacyShieldSettings CompleteProfileSettings() => new()
    {
        Enabled = true,
        Profile = PrivacyShieldProfile.Strict,
        Categories = PrivacyShieldCategories.ForProfile(PrivacyShieldProfile.Strict)
                     | PrivacyCategory.Custom,
        Port = 53,
        UpstreamDns = PrivacyShieldPolicy.DefaultDohUpstream,
        EncryptDnsViaDoh = true,
        EnabledSourceIds = PrivacyShieldSourceCatalog.All.Select(source => source.Id).ToArray(),
        LogQueries = false,
        AutoPointAdapterDns = true,
        AutoUpdateSources = true,
        AutoUpdateIntervalHours = 24,
    };

    /// <summary>Writes <c>privacy-shield.json</c> and <c>community-feed.json</c>.</summary>
    public static void WriteSettings(string localAppData)
    {
        var root = Path.Combine(localAppData, "Ironshroud");
        Directory.CreateDirectory(root);

        File.WriteAllText(
            Path.Combine(root, "privacy-shield.json"),
            JsonSerializer.Serialize(CompleteProfileSettings(), JsonOptions));

        File.WriteAllText(
            Path.Combine(root, "community-feed.json"),
            JsonSerializer.Serialize(
                new
                {
                    enabled = true,
                    url = CommunityFeedCatalog.RecommendedBundleUrl,
                    autoSync = true,
                    tokenProtected = string.Empty,
                },
                JsonOptions));
    }

    /// <summary>
    /// Upgrades an unconfigured enabled request (zero blocklist sources selected) to the seamless
    /// full-protection preset (Strict, all pinned sources, encrypted DoH, and automatic adapter DNS)
    /// while preserving explicit user selections once configured.
    /// </summary>
    public static PrivacyShieldSettings ApplySeamlessDefaultsIfUnconfigured(PrivacyShieldSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (!settings.Enabled || settings.EnabledSourceIds.Count > 0)
        {
            return settings;
        }

        return settings with
        {
            Profile = PrivacyShieldProfile.Strict,
            Categories = PrivacyShieldCategories.ForProfile(PrivacyShieldProfile.Strict)
                         | PrivacyCategory.Custom,
            Port = settings.Port <= 0 ? 53 : settings.Port,
            UpstreamDns = string.IsNullOrWhiteSpace(settings.UpstreamDns)
                ? PrivacyShieldPolicy.DefaultDohUpstream
                : settings.UpstreamDns,
            EncryptDnsViaDoh = true,
            EnabledSourceIds = PrivacyShieldSourceCatalog.All.Select(source => source.Id).ToArray(),
            AutoPointAdapterDns = true,
            AutoUpdateSources = true,
            AutoUpdateIntervalHours = settings.AutoUpdateIntervalHours > 0 ? settings.AutoUpdateIntervalHours : 24,
        };
    }

    /// <summary>
    /// Pushes the preset to the service and asks it to download the blocklists. Best effort: a
    /// stopped service must not fail provisioning, the files remain for the next start.
    /// </summary>
    public static async Task<bool> ApplyAsync(CancellationToken cancellationToken)
    {
        for (var attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                var client = new IpcPipeClient(requestTimeout: TimeSpan.FromSeconds(60));
                var status = await client.SendAsync<PrivacyShieldStatus>(
                    IpcCommandTypes.PrivacyConfigure,
                    CompleteProfileSettings(),
                    cancellationToken).ConfigureAwait(false);
                if (!status.Enabled || !status.Running)
                {
                    if (attempt < 4)
                    {
                        await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
                        continue;
                    }

                    return false;
                }

                // PrivacyConfigure already signals PrivacyShieldWorker to download missing/stale
                // blocklist sources in the background without blocking setup or desktop startup.
                return true;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return false;
            }
            catch (Exception exception) when (exception is IpcClientException or IOException or TimeoutException)
            {
                if (attempt < 4)
                {
                    try
                    {
                        await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        return false;
                    }
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Ensures a freshly installed or previously unconfigured service/daemon receives the complete
    /// Privacy Shield preset on startup across Windows, Linux, and macOS.
    /// </summary>
    public static Task<bool> EnsureAppliedIfPendingAsync(CancellationToken cancellationToken) =>
        EnsureAppliedIfPendingInDirectoryAsync(Ironshroud.Contracts.IronshroudPaths.UserDataDirectory, cancellationToken);

    /// <summary>
    /// Ensures a freshly installed or previously unconfigured service receives the complete
    /// Privacy Shield preset on startup, even when Setup wrote the user file before the service
    /// pipe was reachable. Respects an explicit user disable or custom configuration on the service.
    /// </summary>
    public static Task<bool> EnsureAppliedIfPendingAsync(
        string localAppData,
        CancellationToken cancellationToken) =>
        EnsureAppliedIfPendingInDirectoryAsync(Path.Combine(localAppData, "Ironshroud"), cancellationToken);

    private static async Task<bool> EnsureAppliedIfPendingInDirectoryAsync(
        string ironshroudDataDirectory,
        CancellationToken cancellationToken)
    {
        var privacyConfigPath = Path.Combine(ironshroudDataDirectory, "privacy-shield.json");
        if (!File.Exists(privacyConfigPath))
        {
            var parent = Path.GetDirectoryName(ironshroudDataDirectory);
            if (!string.IsNullOrWhiteSpace(parent))
            {
                WriteSettings(parent);
            }
            return await ApplyAsync(cancellationToken).ConfigureAwait(false);
        }

        string? json = null;
        try
        {
            json = File.ReadAllText(privacyConfigPath);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }

        if (!IsCompleteProfile(json))
        {
            return false;
        }

        try
        {
            var client = new IpcPipeClient(connectTimeout: TimeSpan.FromSeconds(2), requestTimeout: TimeSpan.FromSeconds(15));
            var status = await client.SendAsync<PrivacyShieldStatus>(
                IpcCommandTypes.PrivacyStatus,
                null,
                cancellationToken).ConfigureAwait(false);
            var serviceUnconfigured = !status.Enabled &&
                                      status.Settings.EnabledSourceIds.Count == 0 &&
                                      !status.Settings.AutoPointAdapterDns;
            if (!serviceUnconfigured)
            {
                return status.Enabled;
            }
        }
        catch (Exception exception) when (exception is IpcClientException or IOException or TimeoutException or OperationCanceledException)
        {
            return false;
        }

        return await ApplyAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>True when the settings file asks for the Strict profile with all sources enabled.</summary>
    public static bool IsCompleteProfile(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return false;
        }

        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            var enabled = root.TryGetProperty("enabled", out var enabledElement) && enabledElement.GetBoolean();
            var profile = root.TryGetProperty("profile", out var profileElement) ? profileElement.GetInt32() : -1;
            var sources = root.TryGetProperty("enabledSourceIds", out var sourcesElement) && sourcesElement.GetArrayLength() > 0;
            return enabled && profile == (int)PrivacyShieldProfile.Strict && sources;
        }
        catch (JsonException)
        {
            return false;
        }
    }
}
