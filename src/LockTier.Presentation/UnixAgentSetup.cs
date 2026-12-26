// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;
using LockTier.Contracts.Community;
using LockTier.Contracts.Neural;

namespace LockTier.Presentation;

/// <summary>Headless commands used by the Unix installer, before the desktop single-instance check.</summary>
public static class UnixAgentSetup
{
    private static readonly JsonSerializerOptions ProfileJsonOptions = new() { WriteIndented = true };
    private static readonly JsonSerializerOptions WebJsonOptions = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    public static bool TryHandle(string[] args, out int exitCode)
    {
        exitCode = 0;
        if (args.Length == 0 || args[0] != "--locktier-unix-agent-setup")
        {
            return false;
        }

        var localData = Environment.GetFolderPath(
            Environment.SpecialFolder.LocalApplicationData,
            Environment.SpecialFolderOption.DoNotVerify);
        var runtime = Path.Combine(localData, "LockTier", "modules", "blackbox", "agent-blackbox");
        if (!Path.IsPathFullyQualified(runtime) || StorageSafety.IsReparsePointInPath(runtime))
        {
            Console.Error.WriteLine("LockTier agent setup requires a local application data directory without symbolic links.");
            exitCode = 1;
            return true;
        }

        if (args is [_, "path"])
        {
            Console.WriteLine(runtime);
        }
        else if (args is [_, "refresh"] && File.Exists(AgentPlatform.ResolveHookPython(runtime)))
        {
            AgentHookMaintenance.ProvisionDetectedHooks();
        }
        else if (args is [_, "profile", var rawProfile])
        {
            var profile = InstallProfileStore.NormalizeProfileName(rawProfile);
            WriteUnixProfile(localData, profile);
        }
        else
        {
            Console.Error.WriteLine("LockTier agent setup requires a working LockTier-managed Blackbox runtime to refresh hooks.");
            exitCode = 1;
        }

        return true;
    }

    internal static void WriteUnixProfile(string localData, string profile)
    {
        var normalized = InstallProfileStore.NormalizeProfileName(profile);
        var dir = Path.Combine(localData, "LockTier");
        Directory.CreateDirectory(dir);
        var hasHooks = normalized is InstallProfileStore.FullProfile or InstallProfileStore.EnterpriseProfile;
        var isEnterprise = normalized == InstallProfileStore.EnterpriseProfile;

        File.WriteAllText(
            Path.Combine(dir, InstallProfileStore.FileName),
            JsonSerializer.Serialize(
                new Dictionary<string, object?>
                {
                    ["profile"] = normalized,
                    ["platform"] = OperatingSystem.IsMacOS() ? "macos" : OperatingSystem.IsLinux() ? "linux" : "unix",
                    ["appliedUtc"] = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                    ["threatShieldEnabled"] = true,
                    ["deviceShieldEnabled"] = true,
                    ["neuralEnabled"] = true,
                    ["agentHooksInstalled"] = hasHooks,
                    ["enterpriseProvisioned"] = isEnterprise,
                    ["blackboxInstalled"] = false,
                    ["dkgInstalled"] = false,
                },
                ProfileJsonOptions),
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

        // Guard Block mode, Device Shield & LockTier Neural AI defaults (preserve existing user settings on update)
        try
        {
            var guardStore = new LockTierGuardModeStore(localData);
            if (!File.Exists(guardStore.ConfigPath))
            {
                guardStore.SetMode(LockTierGuardModeStore.BlockMode);
            }
        }
        catch
        {
        }

        try
        {
            var clipPath = Path.Combine(dir, "clipboard-shield-settings.json");
            if (!File.Exists(clipPath))
            {
                new ClipboardShieldSettingsStore(clipPath).Save(ClipboardShieldSettings.Default with { Enabled = true });
            }
        }
        catch
        {
        }

        try
        {
            var neuralStore = new NeuralGuardSettingsStore(localData);
            if (!File.Exists(neuralStore.SettingsPath))
            {
                neuralStore.Save(new NeuralGuardSettings(
                    Enabled: true,
                    StartWithWindows: true,
                    Mode: NeuralGuardMode.HighConfidenceAlert,
                    CommunitySharingEnabled: false,
                    AutoSyncModel: true,
                    EdgeJudgeEnabled: false));
            }
        }
        catch
        {
        }

        if (normalized == InstallProfileStore.SlimProfile)
        {
            try
            {
                var uiModePath = Path.Combine(dir, "ui-mode.txt");
                if (!File.Exists(uiModePath))
                {
                    UiModeSettingsStore.Save(UiMode.Simple, uiModePath);
                }
            }
            catch
            {
            }
        }

        if (normalized is InstallProfileStore.FullProfile or InstallProfileStore.PartialProfile or InstallProfileStore.SlimProfile or InstallProfileStore.EnterpriseProfile)
        {
            var notifPath = Path.Combine(dir, "notifications.txt");
            if (!File.Exists(notifPath)) File.WriteAllText(notifPath, "enabled");
            var trayPath = Path.Combine(dir, "tray-notifications.txt");
            if (!File.Exists(trayPath)) File.WriteAllText(trayPath, "enabled");
            var feedPath = Path.Combine(dir, "community-feed.json");
            if (!File.Exists(feedPath))
            {
                File.WriteAllText(
                    feedPath,
                    JsonSerializer.Serialize(
                        new
                        {
                            enabled = true,
                            url = CommunityFeedCatalog.RecommendedBundleUrl,
                            autoSync = true,
                            tokenProtected = string.Empty,
                        },
                        WebJsonOptions),
                    new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }
        }

        if (!OnboardingStore.IsCompleted)
        {
            OnboardingStore.Save(new OnboardingSettings(
                Completed: true,
                Skipped: true,
                Dkg: false,
                Blackbox: false));
        }
    }
}
