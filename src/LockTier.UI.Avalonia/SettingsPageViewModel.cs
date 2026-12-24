// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Runtime.InteropServices;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Contracts;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.NetworkRecovery;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>Appearance, startup and build information. Only per-user settings are written.</summary>
public sealed partial class SettingsPageViewModel : PageViewModel, IDisposable
{
    private readonly IThemeService _theme;
    private readonly IAutostartService _autostart;
    private readonly FirewallPageViewModel? _firewall;
    private readonly IUserInteraction _ui;
    private readonly IVisualEffectsService _visualEffects;
    private readonly Func<CancellationToken, Task<NetworkRecoveryRestoreResult>>? _restoreNetwork;
    private readonly StartupSettingsStore _startupSettings = new();
    private readonly AgentPaymentGuardPolicyStore _paymentGuardStore = new();
    private readonly UpdateCheckService _updateChecker;
    private readonly bool _ownsUpdateChecker;
    private Func<Task<string>>? _upgradeToFullCallback;
    private InstallProfileSnapshot _installProfile = InstallProfileStore.Load();
    private bool _updatingStartup;
    private bool _updatingFontPreset;

    public SettingsPageViewModel(
        ConnectionMonitor monitor,
        bool serviceMode,
        IThemeService theme,
        IAutostartService autostart,
        FirewallPageViewModel? firewall = null,
        IUserInteraction? userInteraction = null,
        IVisualEffectsService? visualEffects = null,
        Func<CancellationToken, Task<NetworkRecoveryRestoreResult>>? restoreNetwork = null,
        UpdateCheckService? updateChecker = null)
        : base("Settings", "Appearance, build and license information", "G")
    {
        ArgumentNullException.ThrowIfNull(monitor);
        ArgumentNullException.ThrowIfNull(theme);
        ArgumentNullException.ThrowIfNull(autostart);
        _theme = theme;
        _autostart = autostart;
        _firewall = firewall;
        _ui = userInteraction ?? new NullUserInteraction();
        _visualEffects = visualEffects ?? new FixedVisualEffectsService();
        _restoreNetwork = restoreNetwork;
        _ownsUpdateChecker = updateChecker is null;
        _updateChecker = updateChecker ?? new UpdateCheckService(
            typeof(SettingsPageViewModel).Assembly.GetName().Version ?? new Version(0, 0, 0));

        if (_restoreNetwork is not null)
        {
            NetworkRecoveryStatusText =
                "Restore uses the baseline the LockTier service saved before protection changes.";
        }

        CollectorText = monitor.SourceName;
        PollText = $"{monitor.PollInterval.TotalSeconds:0} s · read-only";
        IsServiceConnected = serviceMode;
        ProtocolText = serviceMode
            ? $"IPC contract v{IpcProtocol.CurrentVersion} (service connected)"
            : $"IPC contract v{IpcProtocol.CurrentVersion} (not connected)";
        DataModeText = monitor.SourceName.Contains("demo", StringComparison.OrdinalIgnoreCase)
            ? "DEMO — generated rows, no OS telemetry"
            : "LIVE — local socket inventory, no telemetry";

        _theme.Changed += OnThemeChanged;
        FontPresetStore.Changed += OnFontPresetStoreChanged;
        CurrentThemeText = ThemeLabel(_theme.Current);
        _visualEffects.Changed += OnVisualEffectsChanged;
        CurrentVisualEffectsText = VisualEffectsText();

        var startup = _startupSettings.Load();
        _updatingStartup = true;
        IsAutostartSupported = autostart.IsSupported;
        StartWithWindows = autostart.IsSupported && autostart.IsEnabled;
        StartMinimized = startup.StartMinimized;
        TrayNotificationsEnabled = TraySettingsStore.Enabled;
        NotificationsEnabled = NotificationSettingsStore.Enabled;
        HideBackgroundWindows = BackgroundWindowSettingsStore.Enabled;
        CheckForUpdates = _updateChecker.CheckForUpdates;
        var payPolicy = _paymentGuardStore.LoadOrDefault();
        PaymentGuardEnabled = payPolicy.Enabled;
        PaymentGuardSummaryText = payPolicy.FormatSummary();
        _updatingStartup = false;
        UpdateStartupStatus();
    }

    public bool IsAutostartSupported { get; }

    public string MilestoneText => OperatingSystem.IsMacOS()
        ? $"{LockTier.Contracts.ProductMilestone.Current} · macOS"
        : OperatingSystem.IsLinux()
            ? $"{LockTier.Contracts.ProductMilestone.Current} · Linux"
            : $"{LockTier.Contracts.ProductMilestone.Current} · Windows";

    public string ProtocolText { get; }

    public bool IsServiceConnected { get; }

    public string DataModeText { get; }

    public string CollectorText { get; }

    public string PollText { get; }

    public string StorageText => OperatingSystem.IsMacOS()
        ? "/Library/Application Support/LockTier/locktier.db (daemon)"
        : OperatingSystem.IsLinux()
            ? "/var/lib/locktier/locktier.db (daemon)"
            : @"%LOCALAPPDATA%\LockTier\locktier.db (service mode)";

    public string OsText => OperatingSystem.IsMacOS()
        ? "macOS " + Environment.OSVersion.Version.ToString(3)
        : OperatingSystem.IsLinux()
            ? "Linux " + Environment.OSVersion.Version.ToString(3) + " · " + RuntimeInformation.OSDescription
            : Environment.OSVersion.VersionString;

    public string ProcessText =>
        $"{RuntimeInformation.ProcessArchitecture} · 64-bit process: " +
        $"{(Environment.Is64BitProcess ? "yes" : "no")}";

    public string AppVersion =>
        $"v{typeof(SettingsPageViewModel).Assembly.GetName().Version?.ToString(3) ?? "0.0.0"}";

    public string AboutTagline => "Free & open-source network and AI agent security";

    public string AboutCreatedBy => LockTierDocuments.CreatorLabel;

    public string AboutContributors => LockTierDocuments.ContributorsLine;

    /// <summary>Creator credited separately from the wider core team.</summary>
    public ProjectRole AboutFounder => LockTierDocuments.Founder;

    /// <summary>Core maintainers and platform leads shown in About.</summary>
    public IReadOnlyList<ProjectRole> AboutCoreTeam => LockTierDocuments.CoreTeam;

    /// <summary>Community contributors recognized with Special Thanks.</summary>
    public IReadOnlyList<ProjectRole> AboutSpecialThanks => LockTierDocuments.SpecialThanks;

    public string AboutCoreTeamStatement => LockTierDocuments.CoreTeamStatement;

    public string AboutAffiliationLabel => LockTierDocuments.AffiliationLabel;

    public string AboutAffiliation => LockTierDocuments.AffiliationText;

    public string AboutCopyright => LockTierDocuments.CopyrightLine;

    public string AboutLicense => LockTierDocuments.LicenseName;

    /// <summary>One compact legal line: license and collective copyright.</summary>
    public string AboutLegalLine =>
        $"{LockTierDocuments.ShortLicenseName} \u00B7 {LockTierDocuments.CopyrightLine}";

    /// <summary>True when the host supplied a restore operation.</summary>
    public bool HasNetworkRecovery => _restoreNetwork is not null;

    [ObservableProperty]
    private string _networkRecoveryStatusText = string.Empty;

    /// <summary>Restores the saved DNS servers and removes the captured LockTier-owned rules.</summary>
    [RelayCommand]
    private async Task RestoreNetworkSettingsAsync()
    {
        if (_restoreNetwork is null)
        {
            return;
        }

        NetworkRecoveryStatusText = "Restoring the saved network state...";

        try
        {
            var result = await _restoreNetwork(CancellationToken.None).ConfigureAwait(true);
            NetworkRecoveryStatusText = NetworkRecoveryText.DescribeRestore(result);
        }
        catch (OperationCanceledException)
        {
            NetworkRecoveryStatusText = "Restore was cancelled. The result was not verified.";
        }
        catch (Exception exception) when (exception is InvalidOperationException or UnauthorizedAccessException)
        {
            NetworkRecoveryStatusText =
                $"Restore failed before it could complete: {exception.Message}";
        }
    }

    public string AboutSource => LockTierDocuments.SourceUrl;



    [RelayCommand]
    private Task ViewLicenseAsync() =>
        _ui.ShowDocumentAsync(LockTierDocuments.LicenseName, LockTierDocuments.LicenseBundle, CancellationToken.None);

    [RelayCommand]
    private Task ViewThirdPartyNoticesAsync() =>
        _ui.ShowDocumentAsync("Third-party notices", LockTierDocuments.ThirdPartyNotices, CancellationToken.None);

    [RelayCommand]
    private Task ViewContributorsAsync() =>
        _ui.ShowDocumentAsync("LockTier contributors", LockTierDocuments.Authors, CancellationToken.None);

    [RelayCommand]
    private Task ViewPrivacyPolicyAsync() =>
        _ui.ShowDocumentAsync("LockTier Privacy Policy", LockTierDocuments.PrivacyPolicy, CancellationToken.None);

    [RelayCommand]
    private Task OpenSourceAsync() => OpenExternalAsync(LockTierDocuments.SourceUrl, "Source code", "repository");

    [RelayCommand]
    private Task OpenAffiliationAsync() => OpenExternalAsync(LockTierDocuments.AffiliationUrl, "OpenDKG", "website");

    /// <summary>Opens a maintainer's GitHub profile through the existing external-link path.</summary>
    [RelayCommand]
    private Task OpenProfileAsync(string? url) =>
        OpenExternalAsync(
            string.IsNullOrWhiteSpace(url) ? LockTierDocuments.SourceUrl : url,
            "GitHub profile",
            "profile");

    private async Task OpenExternalAsync(string url, string title, string label)
    {
        try
        {
            await _ui.OpenExternalAsync(url, CancellationToken.None).ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is NotSupportedException or InvalidOperationException)
        {
            await _ui.ShowMessageAsync(
                title,
                $"This build cannot open a browser. The {label} is {url}.",
                CancellationToken.None).ConfigureAwait(true);
        }
    }

    [ObservableProperty]
    private string _currentThemeText = "Dark";

    /// <summary>Selected effects level plus the backdrop the host actually reported.</summary>
    [ObservableProperty]
    private string _currentVisualEffectsText = "Visual effects: Auto";

    [ObservableProperty]
    private bool _trayNotificationsEnabled = true;

    [ObservableProperty]
    private bool _notificationsEnabled = true;

    [ObservableProperty]
    private bool _hideBackgroundWindows = true;

    [ObservableProperty]
    private bool _startWithWindows;

    [ObservableProperty]
    private bool _startMinimized;

    [ObservableProperty]
    private bool _checkForUpdates = true;

    [ObservableProperty]
    private bool _paymentGuardEnabled = true;

    [ObservableProperty]
    private string _paymentGuardSummaryText = string.Empty;

    [ObservableProperty]
    private bool _isCheckingForUpdates;

    [ObservableProperty]
    private string _updateCheckStatusText = string.Empty;

    [ObservableProperty]
    private string _clearLocalDataStatusText = string.Empty;

    [ObservableProperty]
    private string _startupStatusText = "Autostart: off";

    [ObservableProperty]
    private bool _canRepairStartup;

    partial void OnTrayNotificationsEnabledChanged(bool value)
    {
        if (_updatingStartup)
        {
            return;
        }

        TraySettingsStore.SetEnabled(value);
    }

    partial void OnNotificationsEnabledChanged(bool value)
    {
        if (_updatingStartup)
        {
            return;
        }

        NotificationSettingsStore.SetEnabled(value);
        if (!value)
        {
            AlertCenter.MarkAllRead();
        }
    }

    partial void OnPaymentGuardEnabledChanged(bool value)
    {
        if (_updatingStartup)
        {
            return;
        }

        var current = _paymentGuardStore.LoadOrDefault();
        var updated = current with { Enabled = value };
        _paymentGuardStore.Save(updated);
        PaymentGuardSummaryText = updated.FormatSummary();
    }

    partial void OnHideBackgroundWindowsChanged(bool value)
    {
        if (_updatingStartup)
        {
            return;
        }

        BackgroundWindowSettingsStore.SetEnabled(value);
    }

    partial void OnCheckForUpdatesChanged(bool value)
    {
        if (_updatingStartup)
        {
            return;
        }

        _updateChecker.SetCheckForUpdatesEnabled(value);
    }

    [RelayCommand]
    private async Task CheckForUpdatesNowAsync()
    {
        if (IsCheckingForUpdates)
        {
            return;
        }

        IsCheckingForUpdates = true;
        UpdateCheckStatusText = "Checking GitHub for the latest release…";
        try
        {
            var found = await _updateChecker.CheckNowAsync(CancellationToken.None).ConfigureAwait(true);
            if (found)
            {
                UpdateCheckStatusText =
                    $"LockTier v{_updateChecker.LatestVersion} is available. Click the update icon in the top bar to review and install.";
            }
            else if (_updateChecker.LastCheckSucceeded)
            {
                UpdateCheckStatusText = $"Up to date ({AppVersion}).";
            }
            else
            {
                UpdateCheckStatusText = "Could not reach GitHub Releases right now.";
            }
        }
        finally
        {
            IsCheckingForUpdates = false;
        }
    }

    [RelayCommand]
    private async Task ClearLocalDataAsync()
    {
        var confirmed = await _ui.ConfirmAsync(
            "Clear local logs & cache",
            "Delete per-user LockTier logs, evidence trails, cached snapshots, and crash dumps?\n\n" +
            "Your firewall rules and settings stay intact.",
            "Clear data",
            destructive: true,
            CancellationToken.None).ConfigureAwait(true);

        if (!confirmed)
        {
            ClearLocalDataStatusText = "Cancelled.";
            return;
        }

        var userDir = LockTierPaths.UserDataDirectory;
        if (!Directory.Exists(userDir))
        {
            ClearLocalDataStatusText = "No per-user logs or cache files found.";
            return;
        }

        var removed = 0;
        var skipped = 0;

        foreach (var subDir in new[] { "logs", "evidence", "cache", "snapshots" })
        {
            var path = Path.Combine(userDir, subDir);
            if (!Directory.Exists(path))
            {
                continue;
            }

            try
            {
                Directory.Delete(path, recursive: true);
                removed++;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                skipped++;
            }
        }

        foreach (var pattern in new[] { "agent-evidence.jsonl*", "history.db*" })
        {
            try
            {
                foreach (var file in Directory.GetFiles(userDir, pattern))
                {
                    try
                    {
                        File.Delete(file);
                        removed++;
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        skipped++;
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                skipped++;
            }
        }

        ClearLocalDataStatusText = skipped > 0
            ? $"Cleared {removed} item(s); {skipped} item(s) could not be deleted while in use."
            : removed > 0
                ? $"Cleared {removed} local log/cache item(s)."
                : "No local logs or cache files needed removal.";
    }

    [RelayCommand]
    private void TestNotification()
    {
        // Point the test at a real pending decision so the click can demonstrate the highlight.
        var pending = _firewall?.Pending.FirstOrDefault();
        LockTierAlertService.Show(
            "LockTier alert test",
            pending is null
                ? "This is a test alert. A real Shield alert names the executable, the remote endpoint it contacted and the fact that no Block/Allow decision exists yet. LockTier never blocks automatically."
                : $"Test alert: {pending.AppName} opened an outbound connection to {pending.RemoteSummary} and has no Block/Allow decision yet. This is not a malware verdict and nothing is blocked.",
            force: true,
            page: typeof(FirewallPageViewModel),
            focusApps: pending is null ? null : [pending.AppPath],
            lifetime: TimeSpan.FromSeconds(20));
    }

    partial void OnStartWithWindowsChanged(bool value)
    {
        if (_updatingStartup || !IsAutostartSupported)
        {
            return;
        }

        var success = _autostart.SetEnabled(value);
        if (!success)
        {
            _updatingStartup = true;
            StartWithWindows = _autostart.IsEnabled;
            _updatingStartup = false;
        }

        SaveStartupPreferences();
        UpdateStartupStatus();
    }

    partial void OnStartMinimizedChanged(bool value)
    {
        if (_updatingStartup)
        {
            return;
        }

        SaveStartupPreferences();
    }

    [RelayCommand]
    private void RepairStartup()
    {
        if (!IsAutostartSupported)
        {
            return;
        }

        var success = _autostart.Repair();
        _updatingStartup = true;
        StartWithWindows = success;
        _updatingStartup = false;
        SaveStartupPreferences();
        UpdateStartupStatus();
    }

    public void Dispose()
    {
        FontPresetStore.Changed -= OnFontPresetStoreChanged;
        _theme.Changed -= OnThemeChanged;
        _visualEffects.Changed -= OnVisualEffectsChanged;
        if (_ownsUpdateChecker)
        {
            _updateChecker.Dispose();
        }
    }

    public bool IsGlassDarkTheme => _theme.Current == UiTheme.GlassDark;

    public bool IsGlassLightTheme => _theme.Current == UiTheme.GlassLight;

    public bool IsDarkTheme => _theme.Current == UiTheme.Dark;

    public bool IsLightTheme => _theme.Current == UiTheme.Light;

    public bool IsDarkMidnightTheme => _theme.Current == UiTheme.DarkMidnight;

    public bool IsLightWarmTheme => _theme.Current == UiTheme.LightWarm;

    public bool IsMatteCarbonTheme => _theme.Current == UiTheme.MatteCarbon;

    public bool IsBrushedPlatinumTheme => _theme.Current == UiTheme.BrushedPlatinum;

    public bool IsSovereignPlatinumTheme => _theme.Current == UiTheme.SovereignPlatinum;

    public bool IsSovereignLightTheme => _theme.Current == UiTheme.SovereignLight;

    private UiScale _uiScale = UiScaleSettingsStore.Load();

    public event EventHandler<double>? UiScaleChanged;

    public double UiScaleFactor => UiScaleSettingsStore.ToFactor(_uiScale);

    public bool IsCompactScale => _uiScale == UiScale.Compact;

    public bool IsComfortableScale => _uiScale == UiScale.Comfortable;

    public bool IsLargeScale => _uiScale == UiScale.Large;

    public string CurrentUiScaleLabel => _uiScale switch
    {
        UiScale.Compact => "Compact",
        UiScale.Large => "Large",
        _ => "Comfortable",
    };

    public void ApplyUiScaleLabel(string? label) => ApplyUiScale(label switch
    {
        "Compact" => UiScale.Compact,
        "Large" => UiScale.Large,
        _ => UiScale.Comfortable,
    });

    [RelayCommand]
    private void UseCompactScale() => ApplyUiScale(UiScale.Compact);

    [RelayCommand]
    private void UseComfortableScale() => ApplyUiScale(UiScale.Comfortable);

    [RelayCommand]
    private void UseLargeScale() => ApplyUiScale(UiScale.Large);

    private void ApplyUiScale(UiScale scale)
    {
        if (_uiScale == scale)
        {
            return;
        }

        _uiScale = scale;
        UiScaleSettingsStore.Save(scale);
        OnPropertyChanged(nameof(UiScaleFactor));
        OnPropertyChanged(nameof(IsCompactScale));
        OnPropertyChanged(nameof(IsComfortableScale));
        OnPropertyChanged(nameof(IsLargeScale));
        UiScaleChanged?.Invoke(this, UiScaleFactor);
    }

    public bool IsAutoEffects => _visualEffects.Current == VisualEffects.Auto;

    public bool IsFullEffects => _visualEffects.Current == VisualEffects.Full;

    public bool IsReducedEffects => _visualEffects.Current == VisualEffects.Reduced;

    public bool IsNoEffects => _visualEffects.Current == VisualEffects.Off;

    [RelayCommand]
    private void UseAutoEffects() => _visualEffects.Apply(VisualEffects.Auto);

    [RelayCommand]
    private void UseFullEffects() => _visualEffects.Apply(VisualEffects.Full);

    [RelayCommand]
    private void UseReducedEffects() => _visualEffects.Apply(VisualEffects.Reduced);

    [RelayCommand]
    private void UseNoEffects() => _visualEffects.Apply(VisualEffects.Off);

    private void OnVisualEffectsChanged(object? sender, EventArgs e)
    {
        CurrentVisualEffectsText = VisualEffectsText();
        OnPropertyChanged(nameof(IsAutoEffects));
        OnPropertyChanged(nameof(IsFullEffects));
        OnPropertyChanged(nameof(IsReducedEffects));
        OnPropertyChanged(nameof(IsNoEffects));
    }

    private string VisualEffectsText() =>
        $"Visual effects: {VisualEffectsLabels.Label(_visualEffects.Current)}. " +
        $"Backdrop: {_visualEffects.BackdropStatus}.";

    [RelayCommand]
    private void UseDarkTheme() => _theme.Apply(UiTheme.Dark);

    [RelayCommand]
    private void UseLightTheme() => _theme.Apply(UiTheme.Light);

    [RelayCommand]
    private void UseDarkMidnightTheme() => _theme.Apply(UiTheme.DarkMidnight);

    [RelayCommand]
    private void UseLightWarmTheme() => _theme.Apply(UiTheme.LightWarm);

    [RelayCommand]
    private void UseGlassDarkTheme() => _theme.Apply(UiTheme.GlassDark);

    [RelayCommand]
    private void UseGlassLightTheme() => _theme.Apply(UiTheme.GlassLight);

    [RelayCommand]
    private void UseMatteCarbonTheme() => _theme.Apply(UiTheme.MatteCarbon);

    [RelayCommand]
    private void UseBrushedPlatinumTheme() => _theme.Apply(UiTheme.BrushedPlatinum);

    [RelayCommand]
    private void UseSovereignPlatinumTheme() => _theme.Apply(UiTheme.SovereignPlatinum);

    public IReadOnlyList<string> FontPresets => FontPresetStore.AllPresets;

    [ObservableProperty]
    private string _selectedFontPreset = FontPresetStore.Load();

    partial void OnSelectedFontPresetChanged(string value)
    {
        if (!_updatingFontPreset && !string.IsNullOrWhiteSpace(value))
        {
            FontPresetStore.Save(value);
        }
    }

    private void OnFontPresetStoreChanged()
    {
        var loaded = FontPresetStore.Load();
        if (string.Equals(SelectedFontPreset, loaded, StringComparison.Ordinal))
        {
            return;
        }

        _updatingFontPreset = true;
        SelectedFontPreset = loaded;
        _updatingFontPreset = false;
    }

    [RelayCommand]
    private void SelectFontPreset(string? preset)
    {
        if (!string.IsNullOrWhiteSpace(preset))
        {
            SelectedFontPreset = preset;
        }
    }

    [RelayCommand]
    private void UseSovereignLightTheme() => _theme.Apply(UiTheme.SovereignLight);

    private void OnThemeChanged(object? sender, EventArgs e)
    {
        CurrentThemeText = ThemeLabel(_theme.Current);
        OnPropertyChanged(nameof(IsGlassDarkTheme));
        OnPropertyChanged(nameof(IsGlassLightTheme));
        OnPropertyChanged(nameof(IsDarkTheme));
        OnPropertyChanged(nameof(IsLightTheme));
        OnPropertyChanged(nameof(IsDarkMidnightTheme));
        OnPropertyChanged(nameof(IsLightWarmTheme));
        OnPropertyChanged(nameof(IsMatteCarbonTheme));
        OnPropertyChanged(nameof(IsBrushedPlatinumTheme));
        OnPropertyChanged(nameof(IsSovereignPlatinumTheme));
        OnPropertyChanged(nameof(IsSovereignLightTheme));
    }

    private static string ThemeLabel(UiTheme theme) => theme switch
    {
        UiTheme.Light => "Light",
        UiTheme.DarkMidnight => "Dark Midnight",
        UiTheme.LightWarm => "Light Warm",
        UiTheme.GlassDark => "Glass Dark",
        UiTheme.GlassLight => "Glass Light",
        UiTheme.MatteCarbon => "Matte Carbon",
        UiTheme.BrushedPlatinum => "Brushed Platinum",
        UiTheme.SovereignPlatinum => "Sovereign Platinum",
        UiTheme.SovereignLight => "Sovereign Light",
        _ => "Dark",
    };

    private void SaveStartupPreferences() =>
        _startupSettings.Save(new StartupSettings(
            StartWithWindows,
            StartMinimized,
            Environment.ProcessPath ?? string.Empty,
            DateTimeOffset.UtcNow));

    public string InstalledProfileDisplay => _installProfile.DisplayName;

    public bool CanUpgradeToFull => _installProfile.CanUpgradeToFull;

    public bool IsFullOrEnterpriseProfile => !_installProfile.CanUpgradeToFull;

    public string InstalledProfileSummaryText => _installProfile.Profile switch
    {
        InstallProfileStore.SlimProfile =>
            "Slim Personal Essentials active: Firewall, Privacy DNS, Guard Block, Device Shield, and zero-config LockTier Neural AI. AI Agent Guard, MCP Firewall, and Enterprise consoles are hidden to keep the app ultra-clean.",
        InstallProfileStore.PartialProfile =>
            "Partial mode active: All device, network, Guard, and LockTier Neural AI shields are active without modifying AI coding agent hooks.",
        InstallProfileStore.CustomProfile =>
            "Custom component selection active. Upgrade to Full anytime to enable all 13 layers including AI Agent Guard hooks.",
        InstallProfileStore.EnterpriseProfile =>
            "Enterprise Managed Suite active: Full 13-layer local protection with offline ECDSA license, MDM policy enforcement, OCSF SIEM, and Fleet readiness.",
        _ =>
            "Full Protection active: All 13 local layers (Firewall, Privacy DNS, Guard, LockTier Neural AI, Device Shield, AI Agent Guard & MCP) are ready.",
    };

    [ObservableProperty]
    private string _upgradeToFullStatusText = string.Empty;

    public bool HasUpgradeToFullStatus => !string.IsNullOrWhiteSpace(UpgradeToFullStatusText);

    partial void OnUpgradeToFullStatusTextChanged(string value) => OnPropertyChanged(nameof(HasUpgradeToFullStatus));

    public void AttachUpgradeToFull(Func<Task<string>> upgradeCallback)
    {
        _upgradeToFullCallback = upgradeCallback;
        RefreshInstallProfile();
    }

    public void RefreshInstallProfile(InstallProfileSnapshot? snapshot = null)
    {
        _installProfile = snapshot ?? InstallProfileStore.Load();
        OnPropertyChanged(nameof(InstalledProfileDisplay));
        OnPropertyChanged(nameof(CanUpgradeToFull));
        OnPropertyChanged(nameof(IsFullOrEnterpriseProfile));
        OnPropertyChanged(nameof(InstalledProfileSummaryText));
    }

    [RelayCommand]
    private async Task UpgradeToFullAsync()
    {
        if (!CanUpgradeToFull)
        {
            return;
        }

        var confirmed = await _ui.ConfirmAsync(
            "Update to LockTier Full Version",
            "Unlock every LockTier protection layer immediately — zero reinstall and 100% of your rules, history, and quarantine are preserved:\n\n" +
            "  • AI Agent Guard (real-time Block protection + hooks for 11 coding agents)\n" +
            "  • OWASP MCP & AI Supply-Chain Firewall (14 signed Runtime Shields)\n" +
            "  • Layer 11 Secret Vault Proxy & Anti-Exfiltration Gateway\n" +
            "  • Full Advanced diagnostics, AI Analyst & Enterprise license readiness\n\n" +
            "Upgrade this installation to Full Protection now?",
            "Update to Full",
            destructive: false,
            CancellationToken.None).ConfigureAwait(true);
        if (!confirmed)
        {
            return;
        }

        if (_upgradeToFullCallback is not null)
        {
            UpgradeToFullStatusText = await _upgradeToFullCallback().ConfigureAwait(true);
        }
        else if (InstallProfileStore.TryUpgradeToFull())
        {
            RefreshInstallProfile();
            UpgradeToFullStatusText = "Upgraded to LockTier Full Protection (all history preserved).";
        }
        else
        {
            UpgradeToFullStatusText = "Could not update install-profile.json; check permissions on %LocalAppData%\\LockTier.";
        }
    }

    private void UpdateStartupStatus()
    {
        if (!IsAutostartSupported)
        {
            CanRepairStartup = false;
            StartupStatusText = "Autostart: managed by Windows for Store packages";
            return;
        }

        CanRepairStartup = _autostart.CanRepair;
        StartupStatusText = _autostart.StatusText;
    }
}
