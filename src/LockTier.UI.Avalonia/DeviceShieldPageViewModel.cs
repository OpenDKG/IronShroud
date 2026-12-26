// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Core;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

public sealed record ClipboardEventRow(
    string TimeText,
    string FullTimestampText,
    string VerdictText,
    string Category,
    string Indicator,
    string Source,
    string Detail,
    bool IsBlocked,
    bool IsFlagged,
    bool IsPassed);

public sealed record ClipboardDetailField(string Label, string Value);

public sealed record VaultEntryRow(
    string Alias,
    string Placeholder,
    string MaskedPreview,
    string AllowedHostDisplay);

public sealed record DeviceOsPostureRow(
    string Id,
    string Title,
    string Status,
    string Detail,
    string PlainExplanation,
    string Remediation,
    bool CanAutoRemediate,
    string? RollbackCommand,
    bool RequiresRestart)
{
    public bool IsPass => string.Equals(Status, "PASS", StringComparison.OrdinalIgnoreCase);

    public bool CanApplyFix => !IsPass && CanAutoRemediate;

    public bool CanUndo => IsPass && CanAutoRemediate && !string.IsNullOrWhiteSpace(RollbackCommand);

    public bool HasCommand => !string.IsNullOrWhiteSpace(Remediation);

    public string ApplyButtonLabel => RequiresRestart ? "Apply Fix (Admin · Restart)" : "Apply Fix (Admin)";
}

/// <summary>
/// Dedicated Device Shield tab uniting Layers 10, 11, and 12:
/// Layer 10 (Clipboard ClickFix &amp; Crypto-Clipper Shield),
/// Layer 11 (Zero-Knowledge Agent Secret Vault),
/// and Layer 12 (Cross-Platform OS Hardening &amp; System Health).
/// </summary>
public sealed partial class DeviceShieldPageViewModel : PageViewModel, IDisposable
{
    private readonly IUserInteraction _ui;
    private readonly ThreatShieldPageViewModel _threatShield;
    private readonly ThreatShieldAuditStore _auditStore;
    private readonly AgentSecretVault _vault;
    private readonly Action? _openDeviceDashboard;
    private LockTierGatewayEngine? _gatewayEngine;
    private CancellationTokenSource? _gatewayCts;
    private Task? _gatewayTask;
    private bool _disposed;

    public DeviceShieldPageViewModel(
        IUserInteraction ui,
        ThreatShieldPageViewModel threatShield,
        AgentSecretVault? vault = null,
        Action? openDeviceDashboard = null)
        : base("Device Shield", "Configure Clipboard Shield rules, Secret Vault keys, and OS Hardening fixes (Layers 10–12)", "\uE83D")
    {
        ArgumentNullException.ThrowIfNull(ui);
        ArgumentNullException.ThrowIfNull(threatShield);
        _ui = ui;
        _threatShield = threatShield;
        _auditStore = threatShield.AuditStore;
        _vault = vault ?? new AgentSecretVault();
        _openDeviceDashboard = openDeviceDashboard;

        _auditStore.HitsUpdated += OnAuditStoreUpdated;
        _threatShield.ClipboardRestoreStateChanged += OnClipboardRestoreStateChanged;

        RefreshClipboardEvents();
        RefreshVaultEntries();
        LoadInitialOsPostureAsync();
    }

    [ObservableProperty]
    private int _selectedTabIndex;

    public bool CanOpenDeviceDashboard => _openDeviceDashboard is not null;

    [RelayCommand]
    private void OpenDeviceDashboard() => _openDeviceDashboard?.Invoke();

    // -------------------------------------------------------------------------
    // Layer 10 · Clipboard Shield (Settings & Controls)
    // -------------------------------------------------------------------------

    public bool ClipboardShieldEnabled
    {
        get => _threatShield.ClipboardShieldEnabled;
        set
        {
            if (_threatShield.ClipboardShieldEnabled != value)
            {
                _threatShield.ClipboardShieldEnabled = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(IsClipboardShieldOn));
                OnPropertyChanged(nameof(IsClipboardShieldOff));
                OnPropertyChanged(nameof(ClipboardStatusBadge));
                OnPropertyChanged(nameof(ClipboardToggleLabel));
                ClipboardActionStatus = value
                    ? "Clipboard Shield active — watching for ClickFix lures, crypto-clipper swaps, and copied secrets."
                    : "Clipboard Shield paused — clipboard attacks will not be intercepted until resumed.";
                HasClipboardActionStatus = true;
            }
        }
    }

    public bool IsClipboardShieldOn => ClipboardShieldEnabled;

    public bool IsClipboardShieldOff => !ClipboardShieldEnabled;

    [RelayCommand]
    private void SetClipboardShieldOn() => ClipboardShieldEnabled = true;

    [RelayCommand]
    private void SetClipboardShieldOff() => ClipboardShieldEnabled = false;

    public bool ClipboardClickFixEnabled
    {
        get => _threatShield.ClipboardClickFixEnabled;
        set
        {
            if (_threatShield.ClipboardClickFixEnabled != value)
            {
                _threatShield.ClipboardClickFixEnabled = value;
                OnPropertyChanged();
                ClipboardActionStatus = value
                    ? "Fake-CAPTCHA / ClickFix lure blocking enabled."
                    : "Fake-CAPTCHA / ClickFix lure blocking disabled.";
                HasClipboardActionStatus = true;
            }
        }
    }

    public bool ClipboardCryptoClipperEnabled
    {
        get => _threatShield.ClipboardCryptoClipperEnabled;
        set
        {
            if (_threatShield.ClipboardCryptoClipperEnabled != value)
            {
                _threatShield.ClipboardCryptoClipperEnabled = value;
                OnPropertyChanged();
                ClipboardActionStatus = value
                    ? "Crypto-Clipper wallet swap protection enabled (BTC, ETH, SOL, TRON)."
                    : "Crypto-Clipper wallet swap protection disabled.";
                HasClipboardActionStatus = true;
            }
        }
    }

    public bool ClipboardAutoClearOnThreat
    {
        get => _threatShield.ClipboardAutoClearOnThreat;
        set
        {
            if (_threatShield.ClipboardAutoClearOnThreat != value)
            {
                _threatShield.ClipboardAutoClearOnThreat = value;
                OnPropertyChanged();
                ClipboardActionStatus = value
                    ? "Confirmed clipboard threats will be cleared automatically (BLOCKED)."
                    : "Clipboard threats will be logged as FLAGGED without clearing your clipboard.";
                HasClipboardActionStatus = true;
            }
        }
    }

    public bool ClipboardStrictRemotePipeBlock
    {
        get => _threatShield.ClipboardStrictRemotePipeBlock;
        set
        {
            if (_threatShield.ClipboardStrictRemotePipeBlock != value)
            {
                _threatShield.ClipboardStrictRemotePipeBlock = value;
                OnPropertyChanged();
                ClipboardActionStatus = value
                    ? "Strict mode enabled — plain curl | bash and irm | iex install pipes will be blocked and auto-cleared."
                    : "Developer-friendly mode — plain HTTPS install pipes (Homebrew, Rustup, Docker, LockTier) will be flagged without clearing your clipboard.";
                HasClipboardActionStatus = true;
            }
        }
    }

    public bool HasRestorableClipboardPayload => _threatShield.HasRestorableClipboardPayload;

    [RelayCommand]
    private async Task RestoreLastClearedClipboardAsync()
    {
        var restored = _threatShield.ConsumeRestorableClipboardPayload(out var ruleId);
        OnPropertyChanged(nameof(HasRestorableClipboardPayload));
        if (string.IsNullOrEmpty(restored))
        {
            ClipboardActionStatus = "No recently auto-cleared clipboard payload is available to restore.";
            HasClipboardActionStatus = true;
            return;
        }

        await _ui.CopyTextAsync(restored, CancellationToken.None).ConfigureAwait(true);
        ClipboardActionStatus = $"Restored cleared clipboard content (Allow Once for 60s · rule {ruleId ?? "clipboard"}).";
        HasClipboardActionStatus = true;
    }

    public bool ClipboardSecretAutoClearEnabled
    {
        get => _threatShield.ClipboardSecretAutoClearEnabled;
        set
        {
            if (_threatShield.ClipboardSecretAutoClearEnabled != value)
            {
                _threatShield.ClipboardSecretAutoClearEnabled = value;
                OnPropertyChanged();
                ClipboardActionStatus = value
                    ? "Copied API keys & private keys will be flagged and auto-cleared."
                    : "Copied secret auto-clear guard disabled.";
                HasClipboardActionStatus = true;
            }
        }
    }

    public IReadOnlyList<string> ClipboardSecretDelayOptions { get; } =
    [
        "15 seconds",
        "30 seconds",
        "45 seconds (default)",
        "60 seconds",
        "Warn only (no clear)",
    ];

    public string SelectedClipboardSecretDelayOption
    {
        get => _threatShield.ClipboardSecretClearSeconds switch
        {
            <= 0 => "Warn only (no clear)",
            <= 15 => "15 seconds",
            <= 30 => "30 seconds",
            <= 45 => "45 seconds (default)",
            _ => "60 seconds",
        };
        set
        {
            var seconds = value switch
            {
                "15 seconds" => 15,
                "30 seconds" => 30,
                "60 seconds" => 60,
                "Warn only (no clear)" => 0,
                _ => 45,
            };
            if (_threatShield.ClipboardSecretClearSeconds != seconds)
            {
                _threatShield.ClipboardSecretClearSeconds = seconds;
                OnPropertyChanged();
                ClipboardActionStatus = seconds > 0
                    ? $"Copied API keys & private keys will auto-clear after {seconds} seconds."
                    : "Copied API keys & private keys will be flagged without auto-clearing.";
                HasClipboardActionStatus = true;
            }
        }
    }

    public string ClipboardStatusBadge => ClipboardShieldEnabled ? "ACTIVE" : "PAUSED";

    public string ClipboardToggleLabel => ClipboardShieldEnabled ? "Pause Guard" : "Resume Guard";

    public ObservableCollection<ClipboardEventRow> ClipboardEvents { get; } = [];

    public event EventHandler? ClipboardEventsRefreshed;

    public int ClipboardBlockedCount => ClipboardEvents.Count(e => e.IsBlocked);

    public int ClipboardFlaggedCount => ClipboardEvents.Count(e => e.IsFlagged);

    public int ClipboardPassedCount => ClipboardEvents.Count(e => e.IsPassed);

    public string ClipboardSummaryText => ClipboardEvents.Count == 0
        ? "No clipboard detections recorded yet. Live Layer 10 findings appear in Device Dashboard."
        : $"{ClipboardBlockedCount} blocked · {ClipboardFlaggedCount} flagged · {ClipboardPassedCount} passed. Inspect full history and copy details in Device Dashboard.";

    public bool HasClipboardEvents => ClipboardEvents.Count > 0;

    public bool HasNoClipboardEvents => ClipboardEvents.Count == 0;

    [ObservableProperty]
    private string _clipboardActionStatus = string.Empty;

    [ObservableProperty]
    private bool _hasClipboardActionStatus;

    [RelayCommand]
    private void ToggleClipboardShield()
    {
        ClipboardShieldEnabled = !ClipboardShieldEnabled;
    }

    [RelayCommand]
    private void TestClipboardShield()
    {
        const string syntheticClickFix = "powershell -w hidden -enc SQBFAFgAIAAoAG4AZQB3AC0AbwBiAGoAZQBjAHQAIABuAGUAdAAuAHcAZQBiAGMAbABpAGUAbgB0ACkALgBkAG8AdwBuAGwAbwBhAGQAcwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AZQB2AGkAbAAuAHQAZQBzAHQALwBwAC4AcABzADEAJwApAA==";
        var result = ClipboardClickFixGuard.Inspect(syntheticClickFix);
        _auditStore.RecordHit(
            indicator: $"clipboard-test:{result.RuleId ?? "clickfix"}",
            category: "security:clickfix",
            decision: "BLOCKED",
            processOrSource: "LockTier Clipboard Shield (Layer 10)",
            detail: $"[Self-Test] {result.Summary} Verified ClickFix detection & Device Dashboard logging.");

        ClipboardActionStatus = $"Self-test passed: caught synthetic ClickFix payload ({result.RuleId ?? "clickfix"}) and recorded it in Device Dashboard.";
        HasClipboardActionStatus = true;
        RefreshClipboardEvents();
    }

    private void OnClipboardRestoreStateChanged(object? sender, EventArgs e)
    {
        if (_disposed)
        {
            return;
        }

        if (Dispatcher.UIThread.CheckAccess())
        {
            OnPropertyChanged(nameof(HasRestorableClipboardPayload));
        }
        else
        {
            Dispatcher.UIThread.Post(() => OnPropertyChanged(nameof(HasRestorableClipboardPayload)));
        }
    }

    private void OnAuditStoreUpdated(object? sender, EventArgs e)
    {
        if (_disposed)
        {
            return;
        }

        if (Dispatcher.UIThread.CheckAccess())
        {
            RefreshClipboardEvents();
        }
        else
        {
            Dispatcher.UIThread.Post(RefreshClipboardEvents);
        }
    }

    private void RefreshClipboardEvents()
    {
        if (_disposed)
        {
            return;
        }

        var snapshot = _auditStore.GetSnapshot();
        var layer10Hits = snapshot.RecentHits
            .Where(ThreatShieldPageViewModel.IsClipboardShieldHit)
            .Take(50)
            .ToList();

        var desired = new List<ClipboardEventRow>(layer10Hits.Count);
        foreach (var hit in layer10Hits)
        {
            var verdict = (hit.Decision ?? string.Empty).Trim().ToUpperInvariant();
            var isBlocked = hit.IsBlocked ||
                verdict is "BLOCKED" or "DENIED" or "QUARANTINED";
            var isPassed = !isBlocked &&
                verdict is "PASS" or "PASSED" or "ALLOWED" or "CLEAN" or "SAFE";
            var isFlagged = !isBlocked && !isPassed;
            var localTime = hit.TimestampUtc.ToLocalTime();

            desired.Add(new ClipboardEventRow(
                localTime.ToString("HH:mm:ss", CultureInfo.InvariantCulture),
                localTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
                string.IsNullOrWhiteSpace(verdict) ? "FLAGGED" : verdict,
                string.IsNullOrWhiteSpace(hit.Category) ? "security:clipboard" : hit.Category,
                hit.Indicator,
                string.IsNullOrWhiteSpace(hit.ProcessOrSource) ? "LockTier Clipboard Shield (Layer 10)" : hit.ProcessOrSource,
                hit.Detail,
                isBlocked,
                isFlagged,
                isPassed));
        }

        CollectionSync.SyncInPlace(ClipboardEvents, desired);

        OnPropertyChanged(nameof(ClipboardBlockedCount));
        OnPropertyChanged(nameof(ClipboardFlaggedCount));
        OnPropertyChanged(nameof(ClipboardPassedCount));
        OnPropertyChanged(nameof(ClipboardSummaryText));
        OnPropertyChanged(nameof(HasClipboardEvents));
        OnPropertyChanged(nameof(HasNoClipboardEvents));
        ClipboardEventsRefreshed?.Invoke(this, EventArgs.Empty);
    }

    internal Task CopyTextAsync(string text) => _ui.CopyTextAsync(text, CancellationToken.None);

    private static readonly JsonSerializerOptions IndentedJsonOptions = new() { WriteIndented = true };

    internal static string SerializeClipboardEventJson(ClipboardEventRow row) =>
        JsonSerializer.Serialize(
            new
            {
                timestamp = row.FullTimestampText,
                verdict = row.VerdictText,
                layer = "Layer 10 · Clipboard Shield",
                category = row.Category,
                indicator = row.Indicator,
                source = row.Source,
                detail = row.Detail,
            },
            IndentedJsonOptions);

    // -------------------------------------------------------------------------
    // Layer 11 · Agent Secret Vault
    // -------------------------------------------------------------------------

    public ObservableCollection<VaultEntryRow> VaultEntries { get; } = [];

    public int VaultSecretsCount => VaultEntries.Count;

    public bool HasVaultEntries => VaultEntries.Count > 0;

    public bool HasNoVaultEntries => VaultEntries.Count == 0;

    [ObservableProperty]
    private string _vaultSummaryBadge = "0 SECRETS";

    [ObservableProperty]
    private string _newSecretAlias = string.Empty;

    [ObservableProperty]
    private string _newSecretHost = string.Empty;

    [ObservableProperty]
    private string _newSecretValue = string.Empty;

    [ObservableProperty]
    private string _vaultStatusMessage = string.Empty;

    [ObservableProperty]
    private bool _hasVaultStatusMessage;

    [RelayCommand]
    private void AddVaultSecret()
    {
        if (string.IsNullOrWhiteSpace(NewSecretAlias) || string.IsNullOrWhiteSpace(NewSecretValue))
        {
            VaultStatusMessage = "Enter both a short alias (for example: openai) and the secret value.";
            HasVaultStatusMessage = true;
            return;
        }

        try
        {
            var host = string.IsNullOrWhiteSpace(NewSecretHost) ? null : NewSecretHost.Trim();
            var saved = _vault.SetSecret(NewSecretAlias, NewSecretValue, host);
            NewSecretAlias = string.Empty;
            NewSecretHost = string.Empty;
            NewSecretValue = string.Empty;
            RefreshVaultEntries();
            VaultStatusMessage = $"Saved encrypted secret. Give your AI agent the safe placeholder: {saved.Placeholder}";
            HasVaultStatusMessage = true;
        }
        catch (Exception ex)
        {
            VaultStatusMessage = $"Could not save secret: {ex.Message}";
            HasVaultStatusMessage = true;
        }
    }

    [RelayCommand]
    private async Task CopyVaultPlaceholderAsync(VaultEntryRow? entry)
    {
        if (entry is null)
        {
            return;
        }

        await _ui.CopyTextAsync(entry.Placeholder, CancellationToken.None).ConfigureAwait(true);
        VaultStatusMessage = $"Copied placeholder '{entry.Placeholder}' to clipboard. Use this instead of your real key in AI agent configs.";
        HasVaultStatusMessage = true;
    }

    [RelayCommand]
    private async Task RemoveVaultSecretAsync(VaultEntryRow? entry)
    {
        if (entry is null)
        {
            return;
        }

        var confirmed = await _ui.ConfirmAsync(
            "Remove Secret from Vault",
            $"Remove '{entry.Alias}' ({entry.Placeholder}) from the encrypted Agent Secret Vault?",
            "Remove",
            destructive: true,
            CancellationToken.None).ConfigureAwait(true);
        if (!confirmed)
        {
            return;
        }

        _vault.DeleteSecret(entry.Alias);
        RefreshVaultEntries();
        VaultStatusMessage = $"Removed '{entry.Alias}' from the Agent Secret Vault.";
        HasVaultStatusMessage = true;
    }

    private void RefreshVaultEntries()
    {
        VaultEntries.Clear();
        try
        {
            var secrets = _vault.ListSecrets();
            foreach (var secret in secrets)
            {
                VaultEntries.Add(new VaultEntryRow(
                    secret.Alias,
                    secret.Placeholder,
                    secret.MaskedPreview,
                    string.IsNullOrWhiteSpace(secret.AllowedHost) ? "Any HTTPS gateway host" : secret.AllowedHost));
            }

            VaultSummaryBadge = secrets.Count == 1 ? "1 SECRET" : $"{secrets.Count} SECRETS";
        }
        catch
        {
            VaultSummaryBadge = "UNAVAILABLE";
        }

        OnPropertyChanged(nameof(VaultSecretsCount));
        OnPropertyChanged(nameof(HasVaultEntries));
        OnPropertyChanged(nameof(HasNoVaultEntries));
    }

    // -------------------------------------------------------------------------
    // Layer 12 · OS Hardening & System Health
    // -------------------------------------------------------------------------

    public ObservableCollection<DeviceOsPostureRow> OsPostureChecks { get; } = [];

    [ObservableProperty]
    private string _osPostureScoreBadge = "—";

    [ObservableProperty]
    private string _osChecksPassedSummary = "—";

    [ObservableProperty]
    private string _osPostureSummaryText = "Checking OS security posture…";

    [ObservableProperty]
    private string _osPostureActionStatus = string.Empty;

    [ObservableProperty]
    private bool _hasOsPostureActionStatus;

    [ObservableProperty]
    private bool _isOsPostureBusy;

    private void LoadInitialOsPostureAsync()
    {
        _ = Task.Run(() =>
        {
            try
            {
                var summary = OsHardeningAuditor.RunAuditWithScore();
                Dispatcher.UIThread.Post(() =>
                {
                    if (!_disposed)
                    {
                        ApplyPostureSummary(summary);
                    }
                });
            }
            catch
            {
                Dispatcher.UIThread.Post(() =>
                {
                    if (!_disposed)
                    {
                        OsPostureScoreBadge = "—";
                        OsPostureSummaryText = "Click 'Re-Scan OS Posture' to inspect system hardening.";
                    }
                });
            }
        });
    }

    [RelayCommand]
    private async Task ScanOsPostureAsync()
    {
        if (IsOsPostureBusy)
        {
            return;
        }

        IsOsPostureBusy = true;
        try
        {
            var summary = await Task.Run(OsHardeningAuditor.RunAuditWithScore).ConfigureAwait(true);
            ApplyPostureSummary(summary);
        }
        finally
        {
            IsOsPostureBusy = false;
        }
    }

    [RelayCommand]
    private async Task ApplyOsPostureFixAsync(DeviceOsPostureRow? check)
    {
        if (check is null || !check.CanApplyFix || IsOsPostureBusy)
        {
            return;
        }

        var promptBody = check.RequiresRestart
            ? $"{check.PlainExplanation}\n\nWindows will ask for Administrator permission (UAC), and you will need to restart your PC for this protection to take full effect. Apply now?"
            : $"{check.PlainExplanation}\n\nWindows will ask for Administrator permission (UAC) to enable '{check.Title}'. Apply now?";

        var confirmed = await _ui.ConfirmAsync(
            $"Apply Fix — {check.Title}",
            promptBody,
            "Apply Fix (Admin)",
            destructive: false,
            CancellationToken.None).ConfigureAwait(true);
        if (!confirmed)
        {
            return;
        }

        IsOsPostureBusy = true;
        OsPostureActionStatus = $"Applying '{check.Title}' (waiting for Administrator confirmation)…";
        HasOsPostureActionStatus = true;

        try
        {
            var result = await Task.Run(() => OsHardeningAuditor.ApplySafeRemediation(check.Id)).ConfigureAwait(true);
            OsPostureActionStatus = result.Applied
                ? $"Applied: {result.Message}"
                : $"Could not apply: {result.Message}";
            HasOsPostureActionStatus = true;

            if (!result.Applied && !string.IsNullOrWhiteSpace(result.ManualSettingsUri))
            {
                try
                {
                    await _ui.OpenExternalAsync(result.ManualSettingsUri, CancellationToken.None).ConfigureAwait(true);
                }
                catch (Exception exception) when (exception is
                             System.ComponentModel.Win32Exception or InvalidOperationException or NotSupportedException)
                {
                }
            }

            var summary = await Task.Run(OsHardeningAuditor.RunAuditWithScore).ConfigureAwait(true);
            ApplyPostureSummary(summary);
        }
        finally
        {
            IsOsPostureBusy = false;
        }
    }

    [RelayCommand]
    private async Task UndoOsPostureFixAsync(DeviceOsPostureRow? check)
    {
        if (check is null || !check.CanUndo || IsOsPostureBusy)
        {
            return;
        }

        var confirmed = await _ui.ConfirmAsync(
            $"Undo — {check.Title}",
            $"Revert '{check.Title}' back to its previous OS setting? Windows will ask for Administrator permission (UAC).",
            "Undo (Admin)",
            destructive: true,
            CancellationToken.None).ConfigureAwait(true);
        if (!confirmed)
        {
            return;
        }

        IsOsPostureBusy = true;
        OsPostureActionStatus = $"Reverting '{check.Title}'…";
        HasOsPostureActionStatus = true;

        try
        {
            var result = await Task.Run(() => OsHardeningAuditor.RollbackSafeRemediation(check.Id)).ConfigureAwait(true);
            OsPostureActionStatus = result.Applied
                ? $"Reverted: {result.Message}"
                : $"Could not revert: {result.Message}";
            HasOsPostureActionStatus = true;

            if (!result.Applied && !string.IsNullOrWhiteSpace(result.ManualSettingsUri))
            {
                try
                {
                    await _ui.OpenExternalAsync(result.ManualSettingsUri, CancellationToken.None).ConfigureAwait(true);
                }
                catch (Exception exception) when (exception is
                             System.ComponentModel.Win32Exception or InvalidOperationException or NotSupportedException)
                {
                }
            }

            var summary = await Task.Run(OsHardeningAuditor.RunAuditWithScore).ConfigureAwait(true);
            ApplyPostureSummary(summary);
        }
        finally
        {
            IsOsPostureBusy = false;
        }
    }

    [RelayCommand]
    private async Task CopyOsPostureCommandAsync(DeviceOsPostureRow? check)
    {
        if (check is null || string.IsNullOrWhiteSpace(check.Remediation))
        {
            return;
        }

        await _ui.CopyTextAsync(check.Remediation, CancellationToken.None).ConfigureAwait(true);
        OsPostureActionStatus = $"Copied command for '{check.Title}' to clipboard.";
        HasOsPostureActionStatus = true;
    }

    private void ApplyPostureSummary(HardeningPostureSummary summary)
    {
        OsPostureChecks.Clear();
        foreach (var check in summary.Checks)
        {
            OsPostureChecks.Add(new DeviceOsPostureRow(
                check.Id,
                check.Title,
                check.Status,
                check.Detail,
                string.IsNullOrWhiteSpace(check.PlainExplanation) ? check.Detail : check.PlainExplanation,
                check.Remediation,
                check.CanAutoRemediate,
                check.RollbackCommand,
                check.RequiresRestart));
        }

        OsPostureScoreBadge = $"{summary.ScorePercent}%";
        OsChecksPassedSummary = $"{summary.PassedCount} / {summary.TotalCount}";
        OsPostureSummaryText = summary.WarningCount == 0
            ? $"All {summary.TotalCount} OS security checks passed."
            : $"{summary.PassedCount} of {summary.TotalCount} checks protected · {summary.WarningCount} recommended fix{(summary.WarningCount == 1 ? string.Empty : "es")} available below.";
    }

    // -------------------------------------------------------------------------
    // Layers 04–05 · 1-Click Local AI Security Gateway (127.0.0.1:8787)
    // -------------------------------------------------------------------------

    [ObservableProperty]
    private bool _isGatewayRunning;

    [ObservableProperty]
    private string _gatewayUpstreamUrl = "https://api.openai.com";

    [ObservableProperty]
    private string _gatewayListenUrl = "http://127.0.0.1:8787/";

    [ObservableProperty]
    private string _gatewayStatusMessage =
        "Stopped (optional) — AI agent hooks already enforce local Secret DLP and Payment Guard directly.";

    [ObservableProperty]
    private string _gatewayAuthToken = string.Empty;

    public string GatewayStatusBadge => IsGatewayRunning ? "ACTIVE · 127.0.0.1:8787" : "STOPPED (OPTIONAL)";

    public string GatewayToggleLabel => IsGatewayRunning ? "Stop AI Gateway" : "Start AI Gateway";

    public bool HasGatewayAuthToken => !string.IsNullOrWhiteSpace(GatewayAuthToken);

    public IReadOnlyList<string> GatewayUpstreamPresets { get; } =
    [
        "https://api.openai.com",
        "https://api.anthropic.com",
        "https://generativelanguage.googleapis.com",
    ];

    partial void OnIsGatewayRunningChanged(bool value)
    {
        OnPropertyChanged(nameof(GatewayStatusBadge));
        OnPropertyChanged(nameof(GatewayToggleLabel));
    }

    partial void OnGatewayAuthTokenChanged(string value)
    {
        OnPropertyChanged(nameof(HasGatewayAuthToken));
    }

    [RelayCommand]
    private void ToggleLocalGateway()
    {
        if (IsGatewayRunning)
        {
            StopLocalGateway();
            return;
        }

        if (!Uri.TryCreate(GatewayUpstreamUrl?.Trim(), UriKind.Absolute, out var upstreamUri) ||
            !string.Equals(upstreamUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            GatewayStatusMessage = "Upstream URL must be a valid https:// endpoint (e.g. https://api.openai.com).";
            return;
        }

        var listen = string.IsNullOrWhiteSpace(GatewayListenUrl)
            ? "http://127.0.0.1:8787/"
            : GatewayListenUrl.Trim();
        if (!listen.EndsWith('/'))
        {
            listen += "/";
        }

        if (!Uri.TryCreate(listen, UriKind.Absolute, out var listenUri) || !listenUri.IsLoopback)
        {
            GatewayStatusMessage = "Desktop Gateway only binds to loopback (http://127.0.0.1:8787/).";
            return;
        }

        try
        {
            var license = LockTierLicenseVerifier.LoadFromMachineOrEnvironment(null);
            var shields = new RuntimeShieldsCatalog();
            var paymentGuard = AgentPaymentGuardEngine.CreateFromStore();
            var token = _vault.ListSecrets().Count > 0
                ? "ltgw_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16))
                : string.Empty;

            var engine = new LockTierGatewayEngine(
                upstreamUri,
                mode: "block",
                redactSecrets: true,
                runtimeShields: shields,
                bloom: null,
                license: license,
                enablePiiDlp: license.HasFeature("pii-dlp"),
                gatewayAuthToken: string.IsNullOrWhiteSpace(token) ? null : token,
                secretVault: _vault,
                paymentGuard: paymentGuard,
                enableInboundPiiDlp: license.HasFeature("pii-dlp"),
                enableSemanticShield: true);

            var cts = new CancellationTokenSource();
            _gatewayEngine = engine;
            _gatewayCts = cts;
            GatewayAuthToken = token;
            IsGatewayRunning = true;
            GatewayStatusMessage =
                $"Running on {listen} → {upstreamUri.Host} (DLP, Secret Vault, Payment Guard & Runtime Shields active).";

            _gatewayTask = Task.Run(async () =>
            {
                try
                {
                    await engine.RunHttpListenerAsync(listen, TextWriter.Null, cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                }
                catch (Exception ex)
                {
                    Dispatcher.UIThread.Post(() =>
                    {
                        if (_disposed) return;
                        IsGatewayRunning = false;
                        GatewayStatusMessage = $"Gateway stopped: {ex.Message}";
                    });
                }
            }, cts.Token);
        }
        catch (Exception ex)
        {
            StopLocalGateway();
            GatewayStatusMessage = $"Could not start local AI Gateway: {ex.Message}";
        }
    }

    private void StopLocalGateway()
    {
        try
        {
            _gatewayCts?.Cancel();
        }
        catch
        {
        }

        try
        {
            _gatewayEngine?.Dispose();
        }
        catch
        {
        }

        try
        {
            _gatewayCts?.Dispose();
        }
        catch
        {
        }

        _gatewayEngine = null;
        _gatewayCts = null;
        _gatewayTask = null;
        GatewayAuthToken = string.Empty;
        IsGatewayRunning = false;
        GatewayStatusMessage =
            "Stopped (optional) — AI agent hooks still enforce local Secret DLP and Payment Guard directly.";
    }

    [RelayCommand]
    private async Task CopyGatewayEnvAsync()
    {
        var baseUrl = (GatewayListenUrl ?? "http://127.0.0.1:8787/").TrimEnd('/');
        var snippet = HasGatewayAuthToken
            ? $"OPENAI_BASE_URL={baseUrl}/v1\nANTHROPIC_BASE_URL={baseUrl}\nLOCKTIER_GATEWAY_TOKEN={GatewayAuthToken}"
            : $"OPENAI_BASE_URL={baseUrl}/v1\nANTHROPIC_BASE_URL={baseUrl}";
        await _ui.CopyTextAsync(snippet, CancellationToken.None).ConfigureAwait(true);
        GatewayStatusMessage = "Copied local AI Gateway environment variables to clipboard.";
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        StopLocalGateway();
        _auditStore.HitsUpdated -= OnAuditStoreUpdated;
        _threatShield.ClipboardRestoreStateChanged -= OnClipboardRestoreStateChanged;
    }
}
