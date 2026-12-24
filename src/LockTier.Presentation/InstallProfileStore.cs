// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Text.Json;

namespace LockTier.Presentation;

public sealed record InstallProfileSnapshot(
    string Profile,
    bool AgentHooksInstalled,
    bool NeuralEnabled,
    bool IsEnterprise)
{
    public bool IsSlim => string.Equals(Profile, InstallProfileStore.SlimProfile, StringComparison.OrdinalIgnoreCase);

    public bool IsPartial => string.Equals(Profile, InstallProfileStore.PartialProfile, StringComparison.OrdinalIgnoreCase);

    public bool IsFull => string.Equals(Profile, InstallProfileStore.FullProfile, StringComparison.OrdinalIgnoreCase);

    public bool CanUpgradeToFull => IsSlim || IsPartial ||
        (string.Equals(Profile, InstallProfileStore.CustomProfile, StringComparison.OrdinalIgnoreCase) && !AgentHooksInstalled);

    public string DisplayName => Profile switch
    {
        InstallProfileStore.SlimProfile => "Slim (Personal Essentials)",
        InstallProfileStore.PartialProfile => "Partial (Core + Neural, No Agent Hooks)",
        InstallProfileStore.CustomProfile => "Custom Selection",
        InstallProfileStore.EnterpriseProfile => "Enterprise (Managed Suite)",
        _ => "Full Protection (All 13 Layers)",
    };
}

/// <summary>
/// Reads and updates LockTier's per-user <c>install-profile.json</c> marker shared between
/// LockTier.Setup and LockTier.Desktop so Slim/Partial installs can present a focused personal UI
/// and offer a 1-click "Update to Full Version" upgrade in Settings without losing history.
/// </summary>
public static class InstallProfileStore
{
    public const string FileName = "install-profile.json";
    public const string FullProfile = "full";
    public const string PartialProfile = "partial";
    public const string SlimProfile = "slim";
    public const string CustomProfile = "custom";
    public const string EnterpriseProfile = "enterprise";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
    };

    public static string DefaultPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "LockTier",
        FileName);

    public static string NormalizeProfileName(string? raw) => (raw ?? string.Empty).Trim().ToLowerInvariant() switch
    {
        "slim" => SlimProfile,
        "partial" or "light" => PartialProfile,
        "custom" or "optional" => CustomProfile,
        "enterprise" => EnterpriseProfile,
        _ => FullProfile,
    };

    public static InstallProfileSnapshot Load(string? explicitPath = null)
    {
        var path = string.IsNullOrWhiteSpace(explicitPath) ? DefaultPath : explicitPath;
        try
        {
            if (StorageSafety.IsReparsePointInPath(path) || !File.Exists(path))
            {
                return new InstallProfileSnapshot(FullProfile, AgentHooksInstalled: true, NeuralEnabled: true, IsEnterprise: false);
            }

            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return new InstallProfileSnapshot(FullProfile, AgentHooksInstalled: true, NeuralEnabled: true, IsEnterprise: false);
            }

            var root = doc.RootElement;
            var rawProfile = root.TryGetProperty("profile", out var p) && p.ValueKind == JsonValueKind.String
                ? p.GetString()
                : FullProfile;
            var profile = NormalizeProfileName(rawProfile);
            var hooks = root.TryGetProperty("agentHooksInstalled", out var h) && h.ValueKind == JsonValueKind.True;
            var neural = !root.TryGetProperty("neuralEnabled", out var n) || n.ValueKind != JsonValueKind.False;
            var enterprise = profile == EnterpriseProfile ||
                (root.TryGetProperty("enterpriseProvisioned", out var e) && e.ValueKind == JsonValueKind.True);

            return new InstallProfileSnapshot(profile, hooks, neural, enterprise);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return new InstallProfileSnapshot(FullProfile, AgentHooksInstalled: true, NeuralEnabled: true, IsEnterprise: false);
        }
    }

    public static bool TryUpgradeToFull(string? explicitPath = null)
    {
        var path = string.IsNullOrWhiteSpace(explicitPath) ? DefaultPath : explicitPath;
        try
        {
            var dir = Path.GetDirectoryName(path);
            if (StorageSafety.IsReparsePointInPath(path) ||
                (!string.IsNullOrWhiteSpace(dir) && StorageSafety.IsReparsePointInPath(dir)))
            {
                return false;
            }

            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var dict = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            var previousProfile = FullProfile;
            if (File.Exists(path))
            {
                try
                {
                    using var doc = JsonDocument.Parse(File.ReadAllText(path));
                    if (doc.RootElement.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var prop in doc.RootElement.EnumerateObject())
                        {
                            dict[prop.Name] = prop.Value.Clone();
                        }

                        if (doc.RootElement.TryGetProperty("profile", out var prev) && prev.ValueKind == JsonValueKind.String)
                        {
                            previousProfile = NormalizeProfileName(prev.GetString());
                        }
                    }
                }
                catch (JsonException)
                {
                }
            }

            dict["profile"] = FullProfile;
            dict["upgradedFrom"] = previousProfile;
            dict["upgradedUtc"] = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
            dict["agentHooksInstalled"] = true;
            dict["neuralEnabled"] = true;
            dict["threatShieldEnabled"] = true;
            dict["deviceShieldEnabled"] = true;

            var tmp = path + ".tmp-" + Guid.NewGuid().ToString("N");
            File.WriteAllText(tmp, JsonSerializer.Serialize(dict, JsonOptions));
            if (StorageSafety.IsReparsePointInPath(path))
            {
                try
                {
                    File.Delete(tmp);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }

                return false;
            }

            File.Move(tmp, path, overwrite: true);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
