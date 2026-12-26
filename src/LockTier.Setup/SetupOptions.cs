// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;

namespace LockTier.Setup;

public enum SetupInstallMode
{
    Complete = 0,
    Light = 1,
    Optional = 2,
    Slim = 3,
    Enterprise = 4,
}

public sealed record SetupOptions(
    string InstallDir,
    bool CreateShortcut,
    bool StartAfterInstall,
    bool CompleteInstallation,
    bool Silent = false,
    bool AcceptRisk = false,
    bool Uninstall = false,
    bool AllowManualThreatSharing = false,
    bool EnableAutomaticThreatSharing = false,
    SetupInstallMode Mode = SetupInstallMode.Complete,
    bool EnableFirewallShield = true,
    bool EnablePrivacyShield = true,
    bool EnableAutostartAndFeed = true,
    bool InstallBlackbox = false,
    bool InstallDkg = false,
    bool InstallAgentHooks = true,
    bool RemoveData = false,
    bool AllowDowngrade = false,
    string? ParseError = null,
    string? LicenseFilePath = null,
    string? PolicyFilePath = null,
    bool EnableDeviceShield = true,
    bool EnableNeuralGuard = true,
    string? InlineLicenseKey = null,
    bool ApplyEnterpriseHardenedPreset = false,
    bool ForceStrictOfflinePreset = false)
{
    public SetupInstallMode EffectiveMode =>
        Mode == SetupInstallMode.Complete && !CompleteInstallation
            ? SetupInstallMode.Light
            : Mode;

    public bool EffectiveFirewallShield =>
        EffectiveMode == SetupInstallMode.Optional ? EnableFirewallShield : true;

    public bool EffectivePrivacyShield =>
        EffectiveMode == SetupInstallMode.Optional ? EnablePrivacyShield : true;

    public bool EffectiveDeviceShield =>
        EffectiveMode == SetupInstallMode.Optional ? EnableDeviceShield : true;

    public bool EffectiveNeuralGuard =>
        EffectiveMode == SetupInstallMode.Optional ? EnableNeuralGuard : true;

    public bool EffectiveAutostartAndFeed =>
        EffectiveMode == SetupInstallMode.Optional ? EnableAutostartAndFeed : true;

    public bool EffectiveInstallBlackbox =>
        EffectiveMode == SetupInstallMode.Optional && InstallBlackbox;

    public bool EffectiveInstallDkg =>
        EffectiveMode == SetupInstallMode.Optional && InstallDkg;

    public bool EffectiveInstallAgentHooks =>
        EffectiveMode is SetupInstallMode.Complete or SetupInstallMode.Enterprise ||
        (EffectiveMode == SetupInstallMode.Optional && InstallAgentHooks);

    public bool EffectiveIncludeDeveloperTools =>
        EffectiveMode != SetupInstallMode.Slim;

    public bool HasEnterpriseProvisioning =>
        EffectiveMode == SetupInstallMode.Enterprise ||
        !string.IsNullOrWhiteSpace(InlineLicenseKey) ||
        !string.IsNullOrWhiteSpace(LicenseFilePath) ||
        !string.IsNullOrWhiteSpace(PolicyFilePath) ||
        ApplyEnterpriseHardenedPreset ||
        ForceStrictOfflinePreset;

    public bool RequiresWindowsService => EffectiveFirewallShield || EffectivePrivacyShield;

    public static SetupOptions Parse(string[] args)
    {
        var installDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Programs",
            "LockTier");

        var createShortcut = true;
        var startAfterInstall = true;
        var mode = SetupInstallMode.Complete;
        var hasExplicitMode = false;
        var hasComponentOverride = false;
        var enableFirewallShield = true;
        var enablePrivacyShield = true;
        var enableDeviceShield = true;
        var enableNeuralGuard = true;
        var enableAutostartAndFeed = true;
        var installBlackbox = false;
        var installDkg = false;
        var installAgentHooks = true;
        var silent = false;
        var acceptRisk = false;
        var uninstall = false;
        var removeData = false;
        var allowDowngrade = false;
        var allowManualThreatSharing = false;
        var enableAutomaticThreatSharing = false;
        var disableAutomaticThreatSharing = false;
        string? parseError = null;
        string? licenseFilePath = null;
        string? policyFilePath = null;
        string? inlineLicenseKey = null;
        var applyEnterpriseHardenedPreset = false;
        var forceStrictOfflinePreset = false;

        for (var index = 0; index < args.Length; index++)
        {
            var arg = args[index];
            if (arg.StartsWith("--install-dir=", StringComparison.OrdinalIgnoreCase))
            {
                TrySetInstallDir(arg["--install-dir=".Length..], ref installDir, ref parseError);
                continue;
            }
            if (arg.StartsWith("--license-file=", StringComparison.OrdinalIgnoreCase))
            {
                TrySetOptionalFilePath(arg["--license-file=".Length..], "--license-file", ref licenseFilePath, ref parseError);
                continue;
            }
            if (arg.StartsWith("--license-key=", StringComparison.OrdinalIgnoreCase))
            {
                TrySetInlineLicenseKey(arg["--license-key=".Length..], ref inlineLicenseKey, ref parseError);
                continue;
            }
            if (arg.StartsWith("--policy-file=", StringComparison.OrdinalIgnoreCase))
            {
                TrySetOptionalFilePath(arg["--policy-file=".Length..], "--policy-file", ref policyFilePath, ref parseError);
                continue;
            }

            switch (arg.ToLowerInvariant())
            {
                case "--install-dir":
                    if (index + 1 < args.Length)
                    {
                        TrySetInstallDir(args[++index], ref installDir, ref parseError);
                    }
                    else
                    {
                        parseError ??= "--install-dir requires a local folder path value.";
                    }
                    break;
                case "--license-file":
                    if (index + 1 < args.Length)
                    {
                        TrySetOptionalFilePath(args[++index], "--license-file", ref licenseFilePath, ref parseError);
                    }
                    else
                    {
                        parseError ??= "--license-file requires a file path value.";
                    }
                    break;
                case "--license-key":
                    if (index + 1 < args.Length)
                    {
                        TrySetInlineLicenseKey(args[++index], ref inlineLicenseKey, ref parseError);
                    }
                    else
                    {
                        parseError ??= "--license-key requires a license key value.";
                    }
                    break;
                case "--policy-file":
                    if (index + 1 < args.Length)
                    {
                        TrySetOptionalFilePath(args[++index], "--policy-file", ref policyFilePath, ref parseError);
                    }
                    else
                    {
                        parseError ??= "--policy-file requires a file path value.";
                    }
                    break;
                case "--no-shortcut":
                    createShortcut = false;
                    break;
                case "--no-launch":
                    startAfterInstall = false;
                    break;
                case "--complete":
                case "--full":
                    if (hasExplicitMode && mode != SetupInstallMode.Complete)
                    {
                        parseError ??= $"Conflicting install mode flags: cannot combine '{arg}' with '{mode}' mode.";
                        break;
                    }
                    if (hasComponentOverride)
                    {
                        parseError ??= $"Conflicting flags: '{arg}' cannot be passed after component-level --with/--no flags.";
                        break;
                    }
                    hasExplicitMode = true;
                    mode = SetupInstallMode.Complete;
                    enableFirewallShield = true;
                    enablePrivacyShield = true;
                    enableDeviceShield = true;
                    enableNeuralGuard = true;
                    enableAutostartAndFeed = true;
                    installBlackbox = false;
                    installDkg = false;
                    installAgentHooks = true;
                    break;
                case "--light":
                case "--no-hooks":
                case "--partial":
                    if (hasExplicitMode && mode != SetupInstallMode.Light)
                    {
                        parseError ??= $"Conflicting install mode flags: cannot combine '{arg}' with '{mode}' mode.";
                        break;
                    }
                    if (hasComponentOverride)
                    {
                        parseError ??= $"Conflicting flags: '{arg}' cannot be passed after component-level --with/--no flags.";
                        break;
                    }
                    hasExplicitMode = true;
                    mode = SetupInstallMode.Light;
                    enableFirewallShield = true;
                    enablePrivacyShield = true;
                    enableDeviceShield = true;
                    enableNeuralGuard = true;
                    enableAutostartAndFeed = true;
                    installBlackbox = false;
                    installDkg = false;
                    installAgentHooks = false;
                    break;
                case "--slim":
                    if (hasExplicitMode && mode != SetupInstallMode.Slim)
                    {
                        parseError ??= $"Conflicting install mode flags: cannot combine '{arg}' with '{mode}' mode.";
                        break;
                    }
                    if (hasComponentOverride)
                    {
                        parseError ??= $"Conflicting flags: '{arg}' cannot be passed after component-level --with/--no flags.";
                        break;
                    }
                    hasExplicitMode = true;
                    mode = SetupInstallMode.Slim;
                    enableFirewallShield = true;
                    enablePrivacyShield = true;
                    enableDeviceShield = true;
                    enableNeuralGuard = true;
                    enableAutostartAndFeed = true;
                    installBlackbox = false;
                    installDkg = false;
                    installAgentHooks = false;
                    break;
                case "--enterprise":
                    if (hasExplicitMode && mode != SetupInstallMode.Enterprise)
                    {
                        parseError ??= $"Conflicting install mode flags: cannot combine '{arg}' with '{mode}' mode.";
                        break;
                    }
                    if (hasComponentOverride)
                    {
                        parseError ??= $"Conflicting flags: '{arg}' cannot be passed after component-level --with/--no flags.";
                        break;
                    }
                    hasExplicitMode = true;
                    mode = SetupInstallMode.Enterprise;
                    enableFirewallShield = true;
                    enablePrivacyShield = true;
                    enableDeviceShield = true;
                    enableNeuralGuard = true;
                    enableAutostartAndFeed = true;
                    installBlackbox = false;
                    installDkg = false;
                    installAgentHooks = true;
                    break;
                case "--enterprise-hardened":
                    applyEnterpriseHardenedPreset = true;
                    break;
                case "--strict-offline":
                    forceStrictOfflinePreset = true;
                    break;
                case "--optional":
                case "--custom":
                    if (hasExplicitMode && mode != SetupInstallMode.Optional)
                    {
                        parseError ??= $"Conflicting install mode flags: cannot combine '{arg}' with '{mode}' mode.";
                        break;
                    }
                    hasExplicitMode = true;
                    mode = SetupInstallMode.Optional;
                    if (!hasComponentOverride)
                    {
                        enableFirewallShield = true;
                        enablePrivacyShield = true;
                        enableDeviceShield = true;
                        enableNeuralGuard = true;
                        enableAutostartAndFeed = true;
                        installBlackbox = false;
                        installDkg = false;
                        installAgentHooks = false;
                    }
                    break;
                case "--no-firewall":
                case "--with-firewall":
                case "--no-privacy-shield":
                case "--with-privacy-shield":
                case "--no-device-shield":
                case "--with-device-shield":
                case "--no-neural":
                case "--with-neural":
                case "--no-autostart":
                case "--with-autostart":
                case "--no-blackbox":
                case "--with-blackbox":
                case "--no-dkg":
                case "--with-dkg":
                case "--no-agent-hooks":
                case "--with-agent-hooks":
                    if (hasExplicitMode && mode != SetupInstallMode.Optional)
                    {
                        parseError ??= $"Conflicting flags: '{arg}' cannot be combined with explicit '--{mode.ToString().ToLowerInvariant()}' mode; use '--optional'.";
                        break;
                    }
                    hasComponentOverride = true;
                    mode = SetupInstallMode.Optional;
                    switch (arg.ToLowerInvariant())
                    {
                        case "--no-firewall": enableFirewallShield = false; break;
                        case "--with-firewall": enableFirewallShield = true; break;
                        case "--no-privacy-shield": enablePrivacyShield = false; break;
                        case "--with-privacy-shield": enablePrivacyShield = true; break;
                        case "--no-device-shield": enableDeviceShield = false; break;
                        case "--with-device-shield": enableDeviceShield = true; break;
                        case "--no-neural": enableNeuralGuard = false; break;
                        case "--with-neural": enableNeuralGuard = true; break;
                        case "--no-autostart": enableAutostartAndFeed = false; break;
                        case "--with-autostart": enableAutostartAndFeed = true; break;
                        case "--no-blackbox": installBlackbox = false; break;
                        case "--with-blackbox": installBlackbox = true; break;
                        case "--no-dkg": installDkg = false; break;
                        case "--with-dkg": installDkg = true; break;
                        case "--no-agent-hooks": installAgentHooks = false; break;
                        case "--with-agent-hooks": installAgentHooks = true; break;
                    }
                    break;
                case "--silent":
                case "/silent":
                case "/s":
                case "/qn":
                case "/quiet":
                    silent = true;
                    break;
                case "--accept-risk":
                    acceptRisk = true;
                    break;
                case "--allow-manual-threat-sharing":
                    allowManualThreatSharing = true;
                    break;
                case "--enable-automatic-threat-sharing":
                    enableAutomaticThreatSharing = true;
                    break;
                case "--no-automatic-threat-sharing":
                    disableAutomaticThreatSharing = true;
                    break;
                case "--uninstall":
                    uninstall = true;
                    break;
                case "--remove-data":
                case "--purge-data":
                    removeData = true;
                    break;
                case "--keep-data":
                    removeData = false;
                    break;
                case "--allow-downgrade":
                    allowDowngrade = true;
                    break;
            }
        }

        var completeInstallation = mode is SetupInstallMode.Complete or SetupInstallMode.Enterprise;
        var effectiveInstallBlackbox = mode == SetupInstallMode.Optional && installBlackbox;

        return new SetupOptions(
            installDir,
            createShortcut,
            startAfterInstall,
            completeInstallation,
            silent,
            acceptRisk,
            uninstall,
            effectiveInstallBlackbox && allowManualThreatSharing,
            effectiveInstallBlackbox && enableAutomaticThreatSharing && !disableAutomaticThreatSharing,
            mode,
            enableFirewallShield,
            enablePrivacyShield,
            enableAutostartAndFeed,
            installBlackbox,
            installDkg,
            installAgentHooks,
            removeData,
            allowDowngrade,
            parseError,
            licenseFilePath,
            policyFilePath,
            enableDeviceShield,
            enableNeuralGuard,
            inlineLicenseKey,
            applyEnterpriseHardenedPreset,
            forceStrictOfflinePreset);
    }

    private static void TrySetInlineLicenseKey(string raw, ref string? target, ref string? parseError)
    {
        var trimmed = raw.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            parseError ??= "--license-key requires a non-empty license key string.";
            return;
        }

        target = trimmed;
    }

    private static void TrySetOptionalFilePath(string raw, string flagName, ref string? target, ref string? parseError)
    {
        var trimmed = raw.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            parseError ??= $"{flagName} requires a non-empty file path.";
            return;
        }

        try
        {
            var full = Path.GetFullPath(trimmed);
            if (!File.Exists(full))
            {
                parseError ??= $"{flagName} file not found: '{full}'.";
                return;
            }

            target = full;
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            parseError ??= $"{flagName} path is invalid: '{trimmed}'.";
        }
    }

    private static void TrySetInstallDir(string raw, ref string installDir, ref string? parseError)
    {
        var trimmed = raw.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            parseError ??= "--install-dir requires a non-empty local folder path.";
            return;
        }

        string full;
        try
        {
            full = Path.GetFullPath(trimmed);
        }
        catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
        {
            parseError ??= $"--install-dir path is invalid: '{trimmed}'.";
            return;
        }

        var normalized = SetupInstaller.NormalizeChosenInstallDir(full, out var pathError);
        if (string.IsNullOrWhiteSpace(normalized) || !string.IsNullOrWhiteSpace(pathError))
        {
            parseError ??= pathError ?? $"--install-dir path is invalid: '{trimmed}'.";
            return;
        }

        installDir = normalized;
    }
}
