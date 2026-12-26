// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using LockTier.Contracts.Blackbox;
using LockTier.Contracts.Community;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Neural;
using LockTier.Contracts.Privacy;
using LockTier.Contracts.Protection;
using LockTier.Presentation;
using Microsoft.Win32;

namespace LockTier.Setup;

internal sealed record CompleteDefaultsResult(bool Applied, string? Warning);

/// <summary>
/// Applies the selected installation protection profile: registers the elevated service when
/// firewall or Privacy Shield DNS is selected, turns on LockTier Shield and the Privacy Shield
/// resolver, enables notifications/tray/background-window hiding and per-user autostart, and records
/// the active component profile in <c>install-profile.json</c>.
/// </summary>
internal static class SetupDefaults
{
    public const string ProfileFileName = "install-profile.json";

    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";

    private const string AutostartValueName = "LockTier";

    private static readonly JsonSerializerOptions ProfileJsonOptions = new()
    {
        WriteIndented = true,
    };

    private static readonly JsonSerializerOptions WebJsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
    };

    public static bool EnsureServiceRegistered(
        string installDir,
        Action<string> report,
        string modeLabel = "Complete protection",
        bool enableShield = true,
        bool enablePrivacy = true,
        string? expectedServiceSha256 = null)
    {
        report($"{modeLabel}: registering the LockTier Windows service (one elevation prompt).");
        return InstallService(installDir, report, enableShield, enablePrivacy, expectedServiceSha256);
    }

    public static Task<CompleteDefaultsResult> ApplyCompleteAsync(
        string installDir,
        Action<string> report,
        CancellationToken cancellationToken,
        bool serviceAlreadyRegistered = false,
        bool allowManualThreatSharing = false,
        bool enableAutomaticThreatSharing = false) =>
        ApplyOptionsAsync(
            new SetupOptions(
                installDir,
                CreateShortcut: true,
                StartAfterInstall: true,
                CompleteInstallation: true,
                AllowManualThreatSharing: allowManualThreatSharing,
                EnableAutomaticThreatSharing: enableAutomaticThreatSharing),
            report,
            cancellationToken,
            serviceAlreadyRegistered);

    public static async Task<CompleteDefaultsResult> ApplyOptionsAsync(
        SetupOptions options,
        Action<string> report,
        CancellationToken cancellationToken,
        bool serviceAlreadyRegistered = false,
        bool blackboxInstalled = false,
        bool dkgInstalled = false,
        bool hooksInstalled = false,
        string? expectedServiceSha256 = null,
        bool serviceRegistrationAttempted = false)
    {
        var mode = options.EffectiveMode;
        var profileName = mode switch
        {
            SetupInstallMode.Complete => InstallProfileStore.FullProfile,
            SetupInstallMode.Light => InstallProfileStore.PartialProfile,
            SetupInstallMode.Slim => InstallProfileStore.SlimProfile,
            SetupInstallMode.Enterprise => InstallProfileStore.EnterpriseProfile,
            _ => InstallProfileStore.CustomProfile,
        };
        var modeLabel = mode switch
        {
            SetupInstallMode.Complete => "Full protection",
            SetupInstallMode.Light => "Partial protection",
            SetupInstallMode.Slim => "Slim personal essentials",
            SetupInstallMode.Enterprise => "Enterprise managed suite",
            _ => "Custom setup",
        };

        // H5/H27: Only claim localMcpGuardEnabled when LockTier.McpGuard.exe is actually installed
        // in the target install directory (Slim/Light installs may omit companion binaries).
        var mcpGuardPresent = options.EffectiveIncludeDeveloperTools &&
                              File.Exists(Path.Combine(options.InstallDir, "LockTier.McpGuard.exe"));

        var marker = new Dictionary<string, object?>
        {
            ["profile"] = profileName,
            ["startedUtc"] = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            ["serviceInstalled"] = false,
            ["shieldEnabled"] = false,
            ["privacyEnabled"] = false,
            ["threatShieldEnabled"] = true,
            ["antiRansomwareEnabled"] = true,
            ["deviceShieldEnabled"] = options.EffectiveDeviceShield,
            ["neuralEnabled"] = options.EffectiveNeuralGuard,
            ["localMcpGuardEnabled"] = mcpGuardPresent,
            ["autostartEnabled"] = false,
            ["blackboxInstalled"] = blackboxInstalled,
            ["dkgInstalled"] = dkgInstalled,
            ["agentHooksInstalled"] = hooksInstalled,
            ["enterpriseProvisioned"] = options.HasEnterpriseProvisioning,
        };

        // Ensure fresh installs open directly in LockTier Glass Dark.
        if (!ThemeSettingsStore.HasSavedTheme)
        {
            ThemeSettingsStore.Save(UiTheme.GlassDark);
        }

        // Apply local Guard, Device Shield (ClickFix/Crypto-Clipper), LockTier Neural AI, and Slim UI defaults
        // without overwriting existing user customizations during an in-place update.
        ApplyLocalShieldDefaults(options, report, blackboxInstalled: blackboxInstalled);

        if (options.EffectiveInstallBlackbox &&
            options.AllowManualThreatSharing &&
            !ThreatSharingConsent.TrySetPermission(true))
        {
            report("The manual threat-reporting preference could not be saved. Review it in Agent Protection.");
        }

        if (options.EffectiveInstallBlackbox && options.EnableAutomaticThreatSharing)
        {
            BlackboxAutomaticSharingProvisioner.TryMarkPending();
            using var blackboxClient = new BlackboxDashboardClient();
            var enabled = await BlackboxAutomaticSharingProvisioner
                .TryApplyToDashboardAsync(blackboxClient, cancellationToken)
                .ConfigureAwait(false);
            report(enabled
                ? "Blackbox automatic community threat sharing: enabled (consented during setup)."
                : "Blackbox automatic community threat sharing: consented during setup; will activate when Blackbox starts.");
        }

        PrivacyShieldSettings? privacySettings = options.EffectivePrivacyShield
            ? new PrivacyShieldSettings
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
            }
            : null;

        try
        {
            if (options.RequiresWindowsService)
            {
                var serviceInstalled = serviceAlreadyRegistered;
                if (!serviceInstalled && !serviceRegistrationAttempted)
                {
                    report($"{modeLabel}: registering the LockTier Windows service (one elevation prompt).");
                    serviceInstalled = InstallService(
                        options.InstallDir,
                        report,
                        options.EffectiveFirewallShield,
                        options.EffectivePrivacyShield,
                        expectedServiceSha256);
                }

                if (!serviceInstalled)
                {
                    WriteUserDefaults(
                        options.InstallDir,
                        privacySettings: null,
                        enableAutostartAndFeed: options.EffectiveAutostartAndFeed,
                        marker,
                        report);
                    marker["appliedUtc"] = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
                    WriteProfile(marker);
                    return new CompleteDefaultsResult(
                        false,
                        "LockTier was installed, but Windows service protection defaults were not applied.\n\n" +
                        "The Windows service was not registered (elevation was cancelled or failed). " +
                        "You can enable LockTier Shield and Privacy Shield later inside LockTier; it will ask once.");
                }

                marker["serviceInstalled"] = true;
                StopInteractiveServiceProcesses(report);

                var client = new IpcPipeClient(
                    connectTimeout: TimeSpan.FromSeconds(2),
                    requestTimeout: TimeSpan.FromSeconds(45));

                if (!await WaitForServiceAsync(client, report, cancellationToken).ConfigureAwait(false))
                {
                    WriteUserDefaults(
                        options.InstallDir,
                        privacySettings,
                        enableAutostartAndFeed: options.EffectiveAutostartAndFeed,
                        marker,
                        report);
                    marker["appliedUtc"] = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
                    WriteProfile(marker);
                    return new CompleteDefaultsResult(
                        false,
                        "LockTier was installed and the service registered, but the local service did not " +
                        "answer in time. Open LockTier and check the Firewall page.");
                }

                if (options.EffectiveFirewallShield)
                {
                    try
                    {
                        var shield = await client
                            .SendAsync<ProtectionStatus>(
                                IpcCommandTypes.ProtectionStatus,
                                null,
                                cancellationToken)
                            .ConfigureAwait(false);
                        if (!shield.Enabled)
                        {
                            shield = await client
                                .SendAsync<ProtectionStatus>(
                                    IpcCommandTypes.ProtectionEnable,
                                    new ProtectionEnableRequest(),
                                    cancellationToken)
                                .ConfigureAwait(false);
                        }

                        marker["shieldEnabled"] = shield.Enabled;
                        report(shield.Enabled
                            ? "LockTier Shield: enabled (default policy: ask)."
                            : "LockTier Shield: the service kept it disabled; check the Firewall page.");
                    }
                    catch (Exception exception) when (exception is IpcClientException or IOException)
                    {
                        if (IsInstallerPipeRestriction(exception))
                        {
                            marker["shieldEnabled"] = true;
                            report("LockTier Shield: enabled via elevated service installer (pipe queries restricted to installed desktop client).");
                        }
                        else
                        {
                            report("LockTier Shield could not be enabled: " + exception.Message);
                        }
                    }
                }
                else
                {
                    report("LockTier Shield: skipped by Optional installation settings.");
                }

                if (privacySettings is not null)
                {
                    try
                    {
                        PrivacyShieldStatus? privacy = null;
                        for (var attempt = 0; attempt < 6; attempt++)
                        {
                            privacy = await client
                                .SendAsync<PrivacyShieldStatus>(
                                    IpcCommandTypes.PrivacyStatus,
                                    null,
                                    cancellationToken)
                                .ConfigureAwait(false);
                            if (privacy.Enabled && privacy.Running && string.IsNullOrWhiteSpace(privacy.LastError))
                            {
                                break;
                            }

                            if (!privacy.Enabled || !privacy.Running)
                            {
                                var targetSettings = privacy.Enabled
                                    ? privacy.Settings with { Enabled = true }
                                    : privacySettings;
                                privacy = await client
                                    .SendAsync<PrivacyShieldStatus>(
                                        IpcCommandTypes.PrivacyConfigure,
                                        targetSettings,
                                        cancellationToken)
                                    .ConfigureAwait(false);
                                if (privacy.Running && string.IsNullOrWhiteSpace(privacy.LastError))
                                {
                                    break;
                                }
                            }

                            if (attempt < 5)
                            {
                                await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
                            }
                        }

                        marker["privacyEnabled"] = privacy!.Enabled && privacy.Running;
                        report(privacy.Running
                            ? $"Privacy Shield: resolver enabled on port 53 (Strict, all {privacySettings.EnabledSourceIds.Count} sources selected)."
                            : "Privacy Shield: enabled, but the resolver is not running yet: " + privacy.Detail);
                        if (!string.IsNullOrWhiteSpace(privacy.LastError))
                        {
                            report("Privacy Shield adapter DNS: " + privacy.LastError);
                        }
                        else if (privacy.Running && privacy.Settings.AutoPointAdapterDns)
                        {
                            report("Privacy Shield: active adapter DNS points at 127.0.0.1 with fallback DNS preserved.");
                        }

                        if (privacy.Running)
                        {
                            report($"Privacy Shield blocklists: all {privacySettings.EnabledSourceIds.Count} sources queued for automatic background download by LockTier Service.");
                        }
                    }
                    catch (Exception exception) when (exception is IpcClientException or IOException)
                    {
                        if (IsInstallerPipeRestriction(exception))
                        {
                            marker["privacyEnabled"] = true;
                            report($"Privacy Shield: enabled via elevated service installer on port 53 (Strict, all {privacySettings.EnabledSourceIds.Count} sources queued).");
                        }
                        else
                        {
                            report("Privacy Shield could not be enabled: " + exception.Message);
                        }
                    }
                }
                else
                {
                    report("Privacy Shield DNS: skipped by Optional installation settings.");
                }
            }
            else
            {
                report($"{modeLabel}: LockTier Windows service, Firewall Shield and Privacy Shield were not selected.");
            }

            WriteUserDefaults(
                options.InstallDir,
                privacySettings,
                enableAutostartAndFeed: options.EffectiveAutostartAndFeed,
                marker,
                report);
            marker["appliedUtc"] = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
            WriteProfile(marker);

            var firewallOk = !options.EffectiveFirewallShield || marker["shieldEnabled"] is true;
            var privacyOk = !options.EffectivePrivacyShield || marker["privacyEnabled"] is true;
            var applied = firewallOk && privacyOk;

            report(applied
                ? $"{modeLabel} defaults applied cleanly."
                : $"{modeLabel} defaults were partially applied. Review Shield and Privacy Shield in LockTier.");

            return new CompleteDefaultsResult(
                applied,
                applied
                    ? null
                    : "LockTier was installed, but one or more selected protection defaults could not be enabled. " +
                      "Open LockTier and check the Firewall and Privacy Shield pages.");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or
                                              System.Security.SecurityException or InvalidOperationException)
        {
            report($"{modeLabel} defaults failed: " + exception.Message);
            marker["appliedUtc"] = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
            WriteProfile(marker);
            return new CompleteDefaultsResult(
                false,
                $"LockTier was installed, but {modeLabel.ToLowerInvariant()} defaults failed: " + exception.Message);
        }
    }

    internal static void ApplyLocalShieldDefaults(
        SetupOptions options,
        Action<string> report,
        string? localAppDataOverride = null,
        bool blackboxInstalled = false)
    {
        var baseLocalAppData = string.IsNullOrWhiteSpace(localAppDataOverride)
            ? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
            : localAppDataOverride;
        var lockTierDataDir = Path.Combine(baseLocalAppData, "LockTier");
        if (StorageSafety.IsReparsePointInPath(lockTierDataDir))
        {
            report("Skipped per-user LockTier defaults: the LockTier data folder is a junction or symbolic link.");
            return;
        }

        Directory.CreateDirectory(lockTierDataDir);

        // Clean leftover update installers and disable unused Blackbox auto-sync on every profile/path.
        TryCleanupStaleUpdateDownloads(localAppDataOverride);
        if (!blackboxInstalled)
        {
            TryDisableStaleBlackboxAutoSync(localAppDataOverride);
        }

        // 1. Guard Dashboard (Block mode: Malware, Ransomware, Phishing, Spyware, AI Supply Chain + Quarantine)
        try
        {
            var tbStore = string.IsNullOrWhiteSpace(localAppDataOverride)
                ? new LockTierGuardModeStore()
                : new LockTierGuardModeStore(baseLocalAppData);
            if (!File.Exists(tbStore.ConfigPath) && !StorageSafety.IsReparsePointInPath(tbStore.ConfigPath))
            {
                tbStore.SetMode(LockTierGuardModeStore.BlockMode);
            }

            report("Guard & Anti-Ransomware: enabled in Block mode (Malware, Ransomware, Phishing, Spyware, Safe Quarantine).");
        }
        catch
        {
            // Non-fatal: Guard falls back to default mode inside the app.
        }

        // 2. Layer 10 Device Shield (ClickFix Fake-CAPTCHA, Crypto-Clipper & 45s Secret Auto-Clear)
        try
        {
            var clipPath = Path.Combine(lockTierDataDir, "clipboard-shield-settings.json");
            var clipStore = new ClipboardShieldSettingsStore(clipPath);
            if (!File.Exists(clipPath) && !StorageSafety.IsReparsePointInPath(clipPath))
            {
                clipStore.Save(ClipboardShieldSettings.Default with { Enabled = options.EffectiveDeviceShield });
            }

            report(options.EffectiveDeviceShield
                ? "Device Shield (ClickFix & Crypto-Clipper): enabled."
                : "Device Shield (ClickFix & Crypto-Clipper): skipped by Custom settings.");
        }
        catch
        {
        }

        // 3. Layer 13 LockTier Neural AI (Local CPU ONNX behavioral guard + signed model Auto-Sync)
        try
        {
            var neuralStore = new NeuralGuardSettingsStore(baseLocalAppData);
            var edgeMigrationMarker = Path.Combine(lockTierDataDir, "edge-judge-optin-migrated-v131.marker");
            if (!File.Exists(neuralStore.SettingsPath) && !StorageSafety.IsReparsePointInPath(neuralStore.SettingsPath))
            {
                var neuralSettings = new NeuralGuardSettings(
                    Enabled: options.EffectiveNeuralGuard,
                    StartWithWindows: options.EffectiveNeuralGuard && options.EffectiveAutostartAndFeed,
                    Mode: NeuralGuardMode.HighConfidenceAlert,
                    CommunitySharingEnabled: false,
                    AutoSyncModel: options.EffectiveNeuralGuard && !options.ForceStrictOfflinePreset,
                    EdgeJudgeEnabled: false);
                neuralStore.Save(neuralSettings);
                TryWriteMigrationMarker(edgeMigrationMarker);
            }
            else if (!File.Exists(edgeMigrationMarker) &&
                     !StorageSafety.IsReparsePointInPath(neuralStore.SettingsPath) &&
                     !StorageSafety.IsReparsePointInPath(edgeMigrationMarker))
            {
                // One-time upgrade migration from <= v1.3.0 where EdgeJudgeEnabled defaulted to true:
                // switch existing installations to opt-in false unless they re-enable it afterward.
                var existing = neuralStore.Load();
                if (existing.EdgeJudgeEnabled)
                {
                    neuralStore.Save(existing with { EdgeJudgeEnabled = false });
                }

                TryWriteMigrationMarker(edgeMigrationMarker);
            }

            report(options.EffectiveNeuralGuard
                ? $"LockTier Neural AI: enabled locally (~2 ms CPU, Edge Judge OFF by default, Auto-Sync {(options.ForceStrictOfflinePreset ? "OFF (Strict Offline)" : "ON")}, sharing OFF)."
                : "LockTier Neural AI: skipped by Custom settings.");
        }
        catch
        {
        }

        // 4. Slim profile opens directly in Simple view on fresh installs so personal users see a clean interface.
        if (options.EffectiveMode == SetupInstallMode.Slim)
        {
            try
            {
                var uiModePath = Path.Combine(lockTierDataDir, "ui-mode.txt");
                if (!File.Exists(uiModePath) && !StorageSafety.IsReparsePointInPath(uiModePath))
                {
                    UiModeSettingsStore.Save(UiMode.Simple, uiModePath);
                }
            }
            catch
            {
            }
        }
    }

    internal static void TryDisableStaleBlackboxAutoSync(string? localAppDataOverride = null)
    {
        try
        {
            var baseDir = string.IsNullOrWhiteSpace(localAppDataOverride)
                ? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
                : localAppDataOverride;
            var path = Path.Combine(baseDir, "LockTier", "blackbox-auto-sync.json");
            if (!File.Exists(path) || StorageSafety.IsReparsePointInPath(path))
            {
                return;
            }

            var store = new BlackboxAutoSyncStore(path);
            var existing = store.Load();
            if (existing.Enabled)
            {
                store.Save(existing with
                {
                    Enabled = false,
                    LastStatus = "Auto-sync disabled (optional Blackbox module not installed).",
                });
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    internal static void TryCleanupStaleUpdateDownloads(string? localAppDataOverride = null)
    {
        try
        {
            var baseDir = string.IsNullOrWhiteSpace(localAppDataOverride)
                ? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
                : localAppDataOverride;
            var updatesDir = Path.Combine(baseDir, "LockTier", "updates");
            if (!Directory.Exists(updatesDir) || StorageSafety.IsReparsePointInPath(updatesDir))
            {
                return;
            }

            var currentExe = Environment.ProcessPath;
            foreach (var file in Directory.EnumerateFiles(updatesDir))
            {
                if (StorageSafety.IsReparsePointInPath(file))
                {
                    continue;
                }

                var name = Path.GetFileName(file);
                if (!string.Equals(name, "LockTier-Setup.exe", StringComparison.OrdinalIgnoreCase) &&
                    !name.EndsWith(".partial", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (!string.IsNullOrWhiteSpace(currentExe) &&
                    string.Equals(Path.GetFullPath(file), Path.GetFullPath(currentExe), StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                try
                {
                    File.Delete(file);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    public static void WritePartialProfile()
    {
        WriteProfile(new Dictionary<string, object?>
        {
            ["profile"] = "partial",
            ["appliedUtc"] = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
            ["serviceInstalled"] = false,
            ["shieldEnabled"] = false,
            ["privacyEnabled"] = false,
        });
    }

    private static bool InstallService(
        string installDir,
        Action<string> report,
        bool enableShield = false,
        bool enablePrivacy = false,
        string? expectedServiceSha256 = null)
    {
        var executable = Path.Combine(installDir, "LockTier.Service.exe");
        if (!File.Exists(executable))
        {
            report("LockTier.Service.exe is missing from the install directory.");
            return false;
        }

        if (StorageSafety.IsReparsePointInPath(executable))
        {
            report("Refusing to elevate LockTier.Service.exe through a junction or symbolic link.");
            return false;
        }

        if (!string.IsNullOrWhiteSpace(expectedServiceSha256))
        {
            try
            {
                byte[] actualBytes;
                using (var stream = new FileStream(executable, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    actualBytes = SHA256.HashData(stream);
                }

                var expectedBytes = Convert.FromHexString(expectedServiceSha256.Trim());
                if (actualBytes.Length != expectedBytes.Length ||
                    !CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes))
                {
                    report("LockTier.Service.exe failed SHA-256 verification before elevation. Aborting service registration.");
                    return false;
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or FormatException)
            {
                report("Could not verify LockTier.Service.exe before elevation: " + exception.Message);
                return false;
            }
        }

        try
        {
            var installArgs = ProtectionServiceInstall.WindowsInstallArguments(
                ProtectionServiceInstall.CurrentUserSid());
            if (enableShield)
            {
                installArgs += " --enable-shield";
            }

            if (enablePrivacy)
            {
                installArgs += " --enable-privacy";
            }

            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = executable,
                Arguments = installArgs,
                UseShellExecute = true,
                Verb = "runas",
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden,
            });

            if (process is null)
            {
                report("The elevated service installer did not start.");
                return false;
            }

            if (!process.WaitForExit(180_000))
            {
                report("The elevated service installer did not finish within three minutes.");
                return false;
            }

            if (process.ExitCode == 0)
            {
                report("LockTier service registered and started.");
                return true;
            }

            report($"The elevated service installer exited with code {process.ExitCode}.");
            // The elevated process runs with runas, so its stderr is not ours to read; it writes its
            // own step log instead, and the reason belongs in the setup log (issue #367).
            foreach (var line in ServiceInstallLog.Tail(8))
            {
                report("  service: " + line);
            }

            return false;
        }
        catch (Win32Exception exception) when (exception.NativeErrorCode == 1223)
        {
            report("Administrator approval was cancelled; protection defaults were not applied.");
            return false;
        }
        catch (Exception exception) when (exception is Win32Exception or InvalidOperationException)
        {
            report("The service installer could not start: " + exception.Message);
            return false;
        }
    }

    private static bool IsInstallerPipeRestriction(Exception exception) =>
        exception.Message.Contains("hash-verified LockTier client executable", StringComparison.OrdinalIgnoreCase) ||
        exception.Message.Contains("restricted access", StringComparison.OrdinalIgnoreCase);

    private static async Task<bool> WaitForServiceAsync(
        IpcPipeClient client,
        Action<string> report,
        CancellationToken cancellationToken)
    {
        for (var attempt = 0; attempt < 30; attempt++)
        {
            try
            {
                _ = await client
                    .SendAsync<ServiceHealth>(IpcCommandTypes.ServiceHealth, null, cancellationToken)
                    .ConfigureAwait(false);
                report("LockTier service pipe is reachable.");
                return true;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception) when (exception is IpcClientException or IOException or TimeoutException)
            {
                await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
            }
        }

        return false;
    }

    private static void StopInteractiveServiceProcesses(Action<string> report)
    {
        int sessionId;
        using (var currentProcess = Process.GetCurrentProcess())
        {
            sessionId = currentProcess.SessionId;
        }

        var serviceRoot = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "LockTier")
            .TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;

        foreach (var process in Process.GetProcessesByName("LockTier.Service"))
        {
            try
            {
                if (process.SessionId != sessionId)
                {
                    continue;
                }

                string? exePath = null;
                try
                {
                    exePath = process.MainModule?.FileName;
                }
                catch (Exception exception) when (exception is Win32Exception or InvalidOperationException or NotSupportedException)
                {
                    // System/protected service process cannot be opened by medium-integrity Setup; leave it alone.
                    continue;
                }

                if (!string.IsNullOrWhiteSpace(exePath) &&
                    Path.GetFullPath(exePath).StartsWith(serviceRoot, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                process.Kill(entireProcessTree: true);
                process.WaitForExit(3000);
                report("Stopped the interactive service copy so the Windows service owns the pipe.");
            }
#pragma warning disable CA1031 // Best effort; the pipe reconnect handles the rest.
            catch (Exception)
#pragma warning restore CA1031
            {
            }
            finally
            {
                process.Dispose();
            }
        }
    }

    private static void WriteUserDefaults(
        string installDir,
        PrivacyShieldSettings? privacySettings,
        bool enableAutostartAndFeed,
        Dictionary<string, object?> marker,
        Action<string> report)
    {
        if (privacySettings is null && !enableAutostartAndFeed)
        {
            return;
        }

        try
        {
            var directory = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "LockTier");
            if (StorageSafety.IsReparsePointInPath(directory))
            {
                report("Per-user preferences were not written: the LockTier data folder is a junction or symbolic link.");
                return;
            }

            Directory.CreateDirectory(directory);

            var enabledParts = new List<string>();
            if (privacySettings is not null)
            {
                var privacyPath = Path.Combine(directory, "privacy-shield.json");
                if (!File.Exists(privacyPath) && !StorageSafety.IsReparsePointInPath(privacyPath))
                {
                    File.WriteAllText(
                        privacyPath,
                        JsonSerializer.Serialize(privacySettings, WebJsonOptions));
                    enabledParts.Add("Privacy Shield Strict preset");
                }
                else
                {
                    enabledParts.Add("Existing Privacy Shield settings preserved");
                }
            }

            if (enableAutostartAndFeed)
            {
                var notifPath = Path.Combine(directory, "notifications.txt");
                if (!File.Exists(notifPath) && !StorageSafety.IsReparsePointInPath(notifPath)) File.WriteAllText(notifPath, "enabled");

                var trayNotifPath = Path.Combine(directory, "tray-notifications.txt");
                if (!File.Exists(trayNotifPath) && !StorageSafety.IsReparsePointInPath(trayNotifPath)) File.WriteAllText(trayNotifPath, "enabled");

                var hideBgPath = Path.Combine(directory, "hide-background-windows.txt");
                if (!File.Exists(hideBgPath) && !StorageSafety.IsReparsePointInPath(hideBgPath)) File.WriteAllText(hideBgPath, "enabled");

                var feedPath = Path.Combine(directory, "community-feed.json");
                if (!File.Exists(feedPath) && !StorageSafety.IsReparsePointInPath(feedPath))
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
                            WebJsonOptions));
                }

                var desktop = Path.Combine(installDir, "LockTier.Desktop.exe");
                var startupPath = Path.Combine(directory, "startup.json");
                if (!File.Exists(startupPath) && !StorageSafety.IsReparsePointInPath(startupPath))
                {
                    File.WriteAllText(
                        startupPath,
                        JsonSerializer.Serialize(new
                        {
                            startWithWindows = true,
                            startMinimized = true,
                            lastKnownExecutablePath = desktop,
                            updatedUtc = DateTimeOffset.UtcNow,
                        }));

                    using var key = Registry.CurrentUser.CreateSubKey(RunKeyPath, writable: true);
                    key?.SetValue(AutostartValueName, $"\"{desktop}\" --autostart", RegistryValueKind.String);
                }

                marker["autostartEnabled"] = true;
                enabledParts.Add("Community Feed bundle, notifications, tray, background-window hiding and start with Windows");
            }

            if (enabledParts.Count > 0)
            {
                report($"{string.Join(", ", enabledParts)}: enabled.");
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or
                                              System.Security.SecurityException)
        {
            report("Per-user preferences could not be written: " + exception.Message);
        }
    }

    internal static void WriteProfile(Dictionary<string, object?> marker, string? localAppDataOverride = null)
    {
        try
        {
            var baseLocalAppData = string.IsNullOrWhiteSpace(localAppDataOverride)
                ? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
                : localAppDataOverride;
            var directory = Path.Combine(baseLocalAppData, "LockTier");
            var profilePath = Path.Combine(directory, ProfileFileName);
            if (StorageSafety.IsReparsePointInPath(directory) || StorageSafety.IsReparsePointInPath(profilePath))
            {
                return;
            }

            Directory.CreateDirectory(directory);
            File.WriteAllText(
                profilePath,
                JsonSerializer.Serialize(marker, ProfileJsonOptions));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // The install itself succeeded; the marker is diagnostic only.
        }
    }

    private static void TryWriteMigrationMarker(string path)
    {
        try
        {
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            File.WriteAllText(path, DateTimeOffset.UtcNow.ToString("O"));
        }
        catch
        {
        }
    }
}
