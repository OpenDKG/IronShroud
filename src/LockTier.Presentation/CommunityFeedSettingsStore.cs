// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;

namespace LockTier.Presentation;

public sealed record CommunityFeedSettings(bool Enabled, string Url, string Token);

/// <summary>Stores the optional feed URL and protects the optional token with Windows DPAPI.</summary>
public sealed class CommunityFeedSettingsStore(IApiKeyProtector protector)
{
    public const string StarterFeedUrl = "locktier://starter";

    private readonly IApiKeyProtector _protector = protector ?? throw new ArgumentNullException(nameof(protector));

    private static string SettingsPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "LockTier",
        "community-feed.json");

    public CommunityFeedSettings Load()
    {
        try
        {
            if (!File.Exists(SettingsPath))
            {
                return new CommunityFeedSettings(false, string.Empty, string.Empty);
            }

            using var document = JsonDocument.Parse(File.ReadAllText(SettingsPath));
            var root = document.RootElement;
            var enabled = root.TryGetProperty("enabled", out var enabledElement) && enabledElement.GetBoolean();
            var url = root.TryGetProperty("url", out var urlElement) ? urlElement.GetString() ?? string.Empty : string.Empty;
            var protectedToken = root.TryGetProperty("tokenProtected", out var tokenElement)
                ? tokenElement.GetString()
                : null;

            var token = string.IsNullOrWhiteSpace(protectedToken)
                ? string.Empty
                : _protector.Unprotect(protectedToken) ?? string.Empty;

            return new CommunityFeedSettings(enabled, url, token);
        }
        catch (Exception exception) when (exception is
            CryptographicException or JsonException or IOException or FormatException or
            InvalidOperationException or UnauthorizedAccessException)
        {
            return new CommunityFeedSettings(false, string.Empty, string.Empty);
        }
    }

    public void Save(CommunityFeedSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        var directory = Path.GetDirectoryName(SettingsPath)
            ?? throw new InvalidOperationException("Community feed settings path has no directory.");
        Directory.CreateDirectory(directory);

        var protectedToken = string.IsNullOrWhiteSpace(settings.Token)
            ? string.Empty
            : _protector.Protect(settings.Token);

        var json = JsonSerializer.Serialize(new
        {
            enabled = settings.Enabled,
            url = settings.Url,
            tokenProtected = protectedToken,
        });

        var tempPath = $"{SettingsPath}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllText(tempPath, json, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(tempPath, SettingsPath, overwrite: true);
            tempPath = null;
        }
        finally
        {
            if (tempPath is not null)
            {
                try { File.Delete(tempPath); } catch { }
            }
        }
    }
}
