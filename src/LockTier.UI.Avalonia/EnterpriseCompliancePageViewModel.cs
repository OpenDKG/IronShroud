// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

public sealed partial class DlpPackItemViewModel : ObservableObject
{
    public DlpPackItemViewModel(EnterpriseDlpPack pack, bool isSelected, bool isLockedByIt = false)
    {
        Pack = pack;
        _isSelected = isSelected;
        _isLockedByIt = isLockedByIt;
    }

    public EnterpriseDlpPack Pack { get; }
    public string Id => Pack.Id;
    public string Title => Pack.Title;
    public string Subtitle => Pack.Subtitle;
    public string ComplianceTags => Pack.ComplianceTags;
    public string RuleCountText => $"{Pack.Rules.Count} rules";

    [ObservableProperty]
    private bool _isSelected;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanToggle))]
    private bool _isLockedByIt;

    public bool CanToggle => !IsLockedByIt;
}

public sealed partial class DiscoveredMcpAssetItemViewModel : ObservableObject
{
    public DiscoveredMcpAssetItemViewModel(DiscoveredMcpAsset asset)
    {
        Asset = asset;
        _isApproved = asset.IsApproved;
    }

    public DiscoveredMcpAsset Asset { get; }
    public string ServerName => Asset.ServerName;
    public string SourceApp => Asset.SourceApp;
    public string ConfigPath => Asset.ConfigPath;
    public string ConfigSha256 => Asset.ConfigSha256;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusLabel))]
    [NotifyPropertyChangedFor(nameof(ActionButtonLabel))]
    private bool _isApproved;

    public string StatusLabel => IsApproved ? "APPROVED" : "UNAPPROVED";
    public string ActionButtonLabel => IsApproved ? "Revoke" : "Approve";
}

/// <summary>
/// Enterprise Tab 2 — Policies &amp; Compliance:
/// 2-Way PII DLP (Pro+), Industry DLP Policy Packs &amp; Shadow AI Approved MCP Allowlist (Team+),
/// and 1-Click tamper-evident ECDSA-attested Compliance Evidence Bundle (.zip) export (Enterprise).
/// </summary>
public sealed partial class EnterpriseCompliancePageViewModel : PageViewModel, IDisposable
{
    private readonly IUserInteraction _ui;
    private readonly EnterprisePageViewModel _enterprise;
    private readonly DeviceShieldPageViewModel _deviceShield;
    private readonly Func<(bool FirewallOn, bool PrivacyOn, bool ThreatBlockOn, int Blocks24h)>? _getLivePosture;
    private readonly HashSet<string> _approvedServers = new(StringComparer.OrdinalIgnoreCase);
    private bool _disposed;
    private bool _loadingMcpState;

    [ObservableProperty]
    private bool _enforceApprovedMcpOnly;

    [ObservableProperty]
    private string _feedbackText = string.Empty;

    [ObservableProperty]
    private string _lastBundlePath = string.Empty;

    [ObservableProperty]
    private string _mcpSummaryText = "Click Scan Local AI & MCP Assets to inventory configured MCP servers offline.";

    public EnterpriseCompliancePageViewModel(
        IUserInteraction ui,
        EnterprisePageViewModel enterprise,
        DeviceShieldPageViewModel deviceShield,
        Func<(bool FirewallOn, bool PrivacyOn, bool ThreatBlockOn, int Blocks24h)>? getLivePosture = null)
        : base("Policies & Compliance", "2-Way PII DLP, Industry packs, Approved MCP Allowlist & signed Compliance Bundles", "C")
    {
        ArgumentNullException.ThrowIfNull(ui);
        ArgumentNullException.ThrowIfNull(enterprise);
        ArgumentNullException.ThrowIfNull(deviceShield);

        _ui = ui;
        _enterprise = enterprise;
        _deviceShield = deviceShield;
        _getLivePosture = getLivePosture;

        LoadDlpPacks();
        LoadMcpAllowlist();
        _ = ScanLocalMcpAssetsCoreAsync(reportFeedback: false);

        _enterprise.PropertyChanged += OnEnterprisePropertyChanged;
    }

    public ObservableCollection<DlpPackItemViewModel> DlpPacks { get; } = [];
    public ObservableCollection<DiscoveredMcpAssetItemViewModel> DiscoveredMcpAssets { get; } = [];

    public bool IsEnterpriseUnlocked => _enterprise.IsEnterpriseUnlocked;
    public bool IsCommunityMode => _enterprise.IsCommunityMode;
    public bool HasPiiDlp => _enterprise.HasPiiDlp;
    public bool HasCustomDlpRules => _enterprise.HasCustomDlpRules;
    public bool HasMcpGovernance => _enterprise.HasCustomDlpRules || _enterprise.HasFleetAccess;
    public bool HasComplianceBundles => _enterprise.HasComplianceBundles;
    public bool HasFeedback => !string.IsNullOrWhiteSpace(FeedbackText);
    public bool HasDiscoveredMcpAssets => DiscoveredMcpAssets.Count > 0;
    public bool HasNoDiscoveredMcpAssets => DiscoveredMcpAssets.Count == 0;
    public bool HasLastBundle => !string.IsNullOrWhiteSpace(LastBundlePath);

    public string DlpPacksTierNote => HasCustomDlpRules
        ? "Select vertical packs to export linear-time (NonBacktracking) regex rules directly to dlp-rules.json."
        : "Curated Industry DLP Rule Packs unlock with a Team ($15/seat/mo) or Enterprise license.";

    public string ComplianceBundleTierNote => HasComplianceBundles
        ? "Packages evidence.json, COMPLIANCE_REPORT.md, mcp-receipts-status.json, SHA256SUMS.txt, and offline ECDSA P-256 attestation.sig.json mapped to EU AI Act, NIS2, DORA, SOC 2, ISO 27001/42001, HIPAA, GDPR, UAE PDPL, and CBUAE. Strictly excludes all secrets, bearer tokens, license blobs, and prompt text."
        : "Signed EU AI Act / NIS2 / DORA / UAE PDPL Compliance Evidence Bundles (.zip) unlock with an Enterprise license.";

    public bool EnforceOutboundDlp
    {
        get => _enterprise.EnforceOutboundDlp;
        set
        {
            if (_enterprise.EnforceOutboundDlp != value)
            {
                _enterprise.EnforceOutboundDlp = value;
                OnPropertyChanged();
            }
        }
    }

    public bool EnforceInboundDlp
    {
        get => _enterprise.EnforceInboundDlp;
        set
        {
            if (_enterprise.EnforceInboundDlp != value)
            {
                _enterprise.EnforceInboundDlp = value;
                OnPropertyChanged();
            }
        }
    }

    public bool EnforceSemanticShield
    {
        get => _enterprise.EnforceSemanticShield;
        set
        {
            if (_enterprise.EnforceSemanticShield != value)
            {
                _enterprise.EnforceSemanticShield = value;
                OnPropertyChanged();
            }
        }
    }

    public decimal? CircuitBreakerMaxDenialsDecimal
    {
        get => _enterprise.CircuitBreakerMaxDenials;
        set
        {
            var next = Math.Clamp((int)Math.Round(value ?? 5m), 1, 100);
            if (_enterprise.CircuitBreakerMaxDenials != next)
            {
                _enterprise.CircuitBreakerMaxDenials = next;
                OnPropertyChanged();
                OnPropertyChanged(nameof(CircuitBreakerMaxDenials));
            }
        }
    }

    public int CircuitBreakerMaxDenials
    {
        get => _enterprise.CircuitBreakerMaxDenials;
        set
        {
            var next = Math.Clamp(value, 1, 100);
            if (_enterprise.CircuitBreakerMaxDenials != next)
            {
                _enterprise.CircuitBreakerMaxDenials = next;
                OnPropertyChanged();
                OnPropertyChanged(nameof(CircuitBreakerMaxDenialsDecimal));
            }
        }
    }

    public bool IsOutboundDlpLockedByIt => _enterprise.CurrentManagedPolicy.IsEnforced && _enterprise.CurrentManagedPolicy.ForceOutboundPiiDlp;
    public bool IsInboundDlpLockedByIt => _enterprise.CurrentManagedPolicy.IsEnforced && _enterprise.CurrentManagedPolicy.ForceInboundPiiDlp;
    public bool IsCircuitBreakerLockedByIt => _enterprise.CurrentManagedPolicy.IsEnforced && _enterprise.CurrentManagedPolicy.EnforceCircuitBreaker;
    public bool IsMcpAllowlistLockedByIt => _enterprise.CurrentManagedPolicy.IsEnforced && _enterprise.CurrentManagedPolicy.EnforceApprovedMcpOnly;

    public bool CanEditOutboundDlp => HasPiiDlp && !IsOutboundDlpLockedByIt;
    public bool CanEditInboundDlp => HasPiiDlp && !IsInboundDlpLockedByIt;
    public bool CanEditCircuitBreaker => HasPiiDlp && !IsCircuitBreakerLockedByIt;
    public bool CanEditMcpAllowlist => HasMcpGovernance && !IsMcpAllowlistLockedByIt;

    public string DlpRulesPathText => EnterpriseDlpPacks.DefaultDlpRulesPath();
    public string McpAllowlistPathText => ApprovedMcpAllowlistStore.DefaultAllowlistPath();
    public string ComplianceOutputDirText => ComplianceEvidencePackBuilder.DefaultOutputDirectory();

    partial void OnFeedbackTextChanged(string value) => OnPropertyChanged(nameof(HasFeedback));
    partial void OnLastBundlePathChanged(string value) => OnPropertyChanged(nameof(HasLastBundle));

    partial void OnLicenseOrPolicyReloaded();

    partial void OnEnforceApprovedMcpOnlyChanged(bool value)
    {
        if (_loadingMcpState)
        {
            return;
        }

        if (HasMcpGovernance && !IsMcpAllowlistLockedByIt)
        {
            PersistMcpAllowlist(quiet: true);
        }
    }

    [RelayCommand]
    private void SaveDlpSettings()
    {
        var (_, message) = _enterprise.SaveDlpOnlySettings();
        FeedbackText = message;
    }

    [RelayCommand]
    private void ApplySelectedDlpPacks()
    {
        if (!HasCustomDlpRules)
        {
            FeedbackText = "Industry DLP Rule Packs require a Team or Enterprise license key in License & Fleet.";
            return;
        }

        var selectedIds = new HashSet<string>(
            DlpPacks.Where(p => p.IsSelected).Select(p => p.Id),
            StringComparer.OrdinalIgnoreCase);

        if (_enterprise.CurrentManagedPolicy.IsEnforced && _enterprise.CurrentManagedPolicy.ActiveDlpPacks.Count > 0)
        {
            foreach (var forced in _enterprise.CurrentManagedPolicy.ActiveDlpPacks)
            {
                selectedIds.Add(forced);
            }
        }

        var ordered = selectedIds.OrderBy(id => id, StringComparer.OrdinalIgnoreCase).ToArray();
        var (saved, pathOrError, ruleCount) = EnterpriseDlpPacks.SaveSelectedPacks(ordered);
        FeedbackText = saved
            ? $"Applied {ordered.Length} industry DLP pack(s) ({ruleCount} ReDoS-proof rules) to {pathOrError}."
            : $"Failed to save DLP packs: {pathOrError}";
    }

    [RelayCommand]
    private Task ScanLocalMcpAssetsAsync() => ScanLocalMcpAssetsCoreAsync(reportFeedback: true);

    private async Task ScanLocalMcpAssetsCoreAsync(bool reportFeedback)
    {
        var state = BuildAllowlistState();
        var found = await Task.Run(() => ApprovedMcpAllowlistStore.DiscoverLocalMcpAssets(state)).ConfigureAwait(true);
        if (_disposed)
        {
            return;
        }

        DiscoveredMcpAssets.Clear();
        foreach (var item in found)
        {
            DiscoveredMcpAssets.Add(new DiscoveredMcpAssetItemViewModel(item));
        }

        var approvedCount = DiscoveredMcpAssets.Count(m => m.IsApproved);
        var nowLocal = DateTimeOffset.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        McpSummaryText = DiscoveredMcpAssets.Count == 0
            ? $"Last scanned at {nowLocal} — no local MCP servers discovered across Claude, Cursor, Windsurf, OpenCode, Codex, Gemini CLI, Copilot CLI, Cline, Antigravity, or VS Code."
            : $"Last scanned at {nowLocal} — discovered {DiscoveredMcpAssets.Count} MCP server(s) locally ({approvedCount} approved, {DiscoveredMcpAssets.Count - approvedCount} unapproved).";

        if (reportFeedback)
        {
            FeedbackText = McpSummaryText;
        }

        OnPropertyChanged(nameof(HasDiscoveredMcpAssets));
        OnPropertyChanged(nameof(HasNoDiscoveredMcpAssets));
    }

    [RelayCommand]
    private void ToggleApproveMcp(DiscoveredMcpAssetItemViewModel? item)
    {
        if (item is null)
        {
            return;
        }

        if (!HasMcpGovernance)
        {
            FeedbackText = "Approved MCP Allowlist management requires a Team or Enterprise license key in License & Fleet.";
            return;
        }

        if (IsMcpAllowlistLockedByIt)
        {
            FeedbackText = "Approved MCP Allowlist is locked by your organization's MDM Managed Policy.";
            return;
        }

        if (item.IsApproved)
        {
            _approvedServers.Remove(item.ServerName);
            item.IsApproved = false;
        }
        else
        {
            _approvedServers.Add(item.ServerName);
            item.IsApproved = true;
        }

        // Keep duplicate server entries across different IDEs in sync.
        foreach (var row in DiscoveredMcpAssets)
        {
            if (string.Equals(row.ServerName, item.ServerName, StringComparison.OrdinalIgnoreCase))
            {
                row.IsApproved = item.IsApproved;
            }
        }

        PersistMcpAllowlist(quiet: false);
        var approvedCount = DiscoveredMcpAssets.Count(m => m.IsApproved);
        McpSummaryText = $"Discovered {DiscoveredMcpAssets.Count} MCP server(s) locally ({approvedCount} approved, {DiscoveredMcpAssets.Count - approvedCount} unapproved).";
    }

    [RelayCommand]
    private async Task ExportComplianceBundleAsync()
    {
        if (!HasComplianceBundles)
        {
            FeedbackText = "Signed 1-Click Compliance Evidence Bundles (.zip) require an active Enterprise license.";
            return;
        }

        var posture = _getLivePosture?.Invoke() ?? (FirewallOn: false, PrivacyOn: false, ThreatBlockOn: false, Blocks24h: 0);
        var activePacks = DlpPacks.Where(p => p.IsSelected).Select(p => p.Id).ToArray();
        var allowlistState = BuildAllowlistState();
        var assets = DiscoveredMcpAssets.Select(m => m.Asset with { IsApproved = m.IsApproved }).ToArray();
        var license = _enterprise.CurrentLicense;
        var managedPolicy = _enterprise.CurrentManagedPolicy;
        var outboundDlp = EnforceOutboundDlp;
        var inboundDlp = EnforceInboundDlp;
        var semanticShield = EnforceSemanticShield;
        var maxDenials = CircuitBreakerMaxDenials;
        var vaultCount = _deviceShield.VaultEntries.Count;

        FeedbackText = "Generating signed Compliance Evidence Bundle…";
        var result = await Task.Run(() =>
        {
            var osPosture = OsHardeningAuditor.RunAuditWithScore();
            var neuralGuardOn = new NeuralGuardSettingsStore().Load().Enabled || managedPolicy.ForceNeuralGuardOn;
            var input = new ComplianceEvidenceInput(
                License: license,
                ManagedPolicy: managedPolicy,
                FirewallOn: posture.FirewallOn,
                PrivacyOn: posture.PrivacyOn,
                ThreatBlockOn: posture.ThreatBlockOn,
                Blocks24h: posture.Blocks24h,
                OutboundPiiDlp: outboundDlp,
                InboundPiiDlp: inboundDlp,
                SemanticShield: semanticShield,
                CircuitBreakerMaxDenials: maxDenials,
                ActiveDlpPacks: activePacks,
                McpAllowlist: allowlistState,
                DiscoveredMcpAssets: assets,
                OsPosture: osPosture,
                VaultSecretCount: vaultCount,
                NeuralGuardOn: neuralGuardOn);

            return ComplianceEvidencePackBuilder.ExportZipBundle(input);
        }).ConfigureAwait(true);

        FeedbackText = result.Message;
        if (result.Succeeded)
        {
            LastBundlePath = result.BundlePath;
        }
    }

    [RelayCommand]
    private async Task VerifyLatestComplianceBundleAsync()
    {
        var initialTarget = LastBundlePath;
        FeedbackText = "Verifying compliance bundle cryptographic attestation…";
        var (target, verification) = await Task.Run(() =>
        {
            var resolved = initialTarget;
            if (string.IsNullOrWhiteSpace(resolved) || !File.Exists(resolved))
            {
                var dir = ComplianceEvidencePackBuilder.DefaultOutputDirectory();
                if (Directory.Exists(dir))
                {
                    resolved = Directory.EnumerateFiles(dir, "locktier-compliance-*.zip")
                        .OrderByDescending(File.GetLastWriteTimeUtc)
                        .FirstOrDefault() ?? string.Empty;
                }
            }

            if (string.IsNullOrWhiteSpace(resolved) || !File.Exists(resolved))
            {
                return (string.Empty, (ComplianceBundleVerificationResult?)null);
            }

            return (resolved, ComplianceEvidencePackBuilder.VerifyComplianceBundleZipDetailed(resolved));
        }).ConfigureAwait(true);

        if (verification is null || string.IsNullOrWhiteSpace(target))
        {
            FeedbackText = "No exported compliance bundle (.zip) found yet. Export a bundle first.";
            return;
        }

        LastBundlePath = target;
        FeedbackText = verification.Verified
            ? $"VERIFIED OK ({Path.GetFileName(target)}): {verification.Detail}"
            : $"VERIFICATION FAILED ({Path.GetFileName(target)}): {verification.Detail}";
    }

    [RelayCommand]
    private async Task OpenComplianceFolderAsync()
    {
        var dir = ComplianceEvidencePackBuilder.DefaultOutputDirectory();
        try
        {
            Directory.CreateDirectory(dir);
            await _ui.OpenExternalAsync(dir, CancellationToken.None).ConfigureAwait(true);
        }
        catch (Exception ex)
        {
            FeedbackText = $"Could not open compliance folder: {ex.Message}";
        }
    }

    private void LoadDlpPacks()
    {
        var saved = new HashSet<string>(EnterpriseDlpPacks.LoadSelectedPackIds(), StringComparer.OrdinalIgnoreCase);
        var mdmForced = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (_enterprise.CurrentManagedPolicy.IsEnforced && _enterprise.CurrentManagedPolicy.ActiveDlpPacks.Count > 0)
        {
            foreach (var p in _enterprise.CurrentManagedPolicy.ActiveDlpPacks)
            {
                saved.Add(p);
                mdmForced.Add(p);
            }
        }

        DlpPacks.Clear();
        foreach (var pack in EnterpriseDlpPacks.All)
        {
            DlpPacks.Add(new DlpPackItemViewModel(pack, saved.Contains(pack.Id), mdmForced.Contains(pack.Id)));
        }
    }

    private void LoadMcpAllowlist()
    {
        _loadingMcpState = true;
        try
        {
            var loaded = ApprovedMcpAllowlistStore.Load();
            _approvedServers.Clear();
            foreach (var s in loaded.ApprovedServers)
            {
                _approvedServers.Add(s);
            }

            if (_enterprise.CurrentManagedPolicy.IsEnforced)
            {
                foreach (var s in _enterprise.CurrentManagedPolicy.ApprovedMcpServers)
                {
                    _approvedServers.Add(s);
                }
            }

            EnforceApprovedMcpOnly = loaded.EnforceApprovedOnly ||
                                     (_enterprise.CurrentManagedPolicy.IsEnforced && _enterprise.CurrentManagedPolicy.EnforceApprovedMcpOnly);
        }
        finally
        {
            _loadingMcpState = false;
        }
    }

    private ApprovedMcpAllowlistState BuildAllowlistState() =>
        new(EnforceApprovedMcpOnly, _approvedServers.OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToArray());

    private void PersistMcpAllowlist(bool quiet)
    {
        var (saved, msg) = ApprovedMcpAllowlistStore.Save(BuildAllowlistState());
        if (!quiet || !saved)
        {
            FeedbackText = saved
                ? $"Saved Approved MCP Allowlist ({_approvedServers.Count} server(s)) to {msg}."
                : $"Could not save Approved MCP Allowlist: {msg}";
        }
    }

    private void OnEnterprisePropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is null
            or nameof(EnterprisePageViewModel.IsEnterpriseUnlocked)
            or nameof(EnterprisePageViewModel.IsCommunityMode)
            or nameof(EnterprisePageViewModel.HasPiiDlp)
            or nameof(EnterprisePageViewModel.HasCustomDlpRules)
            or nameof(EnterprisePageViewModel.HasSiemExport)
            or nameof(EnterprisePageViewModel.HasFleetAccess)
            or nameof(EnterprisePageViewModel.HasComplianceBundles)
            or nameof(EnterprisePageViewModel.CurrentManagedPolicy)
            or nameof(EnterprisePageViewModel.EnforceOutboundDlp)
            or nameof(EnterprisePageViewModel.EnforceInboundDlp)
            or nameof(EnterprisePageViewModel.EnforceSemanticShield)
            or nameof(EnterprisePageViewModel.CircuitBreakerMaxDenials))
        {
            if (e.PropertyName is null
                or nameof(EnterprisePageViewModel.CurrentManagedPolicy)
                or nameof(EnterprisePageViewModel.IsEnterpriseUnlocked))
            {
                LoadDlpPacks();
                LoadMcpAllowlist();
            }

            if (IsMcpAllowlistLockedByIt && !EnforceApprovedMcpOnly)
            {
                _loadingMcpState = true;
                EnforceApprovedMcpOnly = true;
                _loadingMcpState = false;
            }

            OnPropertyChanged(nameof(IsEnterpriseUnlocked));
            OnPropertyChanged(nameof(IsCommunityMode));
            OnPropertyChanged(nameof(HasPiiDlp));
            OnPropertyChanged(nameof(HasCustomDlpRules));
            OnPropertyChanged(nameof(HasMcpGovernance));
            OnPropertyChanged(nameof(HasComplianceBundles));
            OnPropertyChanged(nameof(DlpPacksTierNote));
            OnPropertyChanged(nameof(ComplianceBundleTierNote));
            OnPropertyChanged(nameof(EnforceOutboundDlp));
            OnPropertyChanged(nameof(EnforceInboundDlp));
            OnPropertyChanged(nameof(EnforceSemanticShield));
            OnPropertyChanged(nameof(CircuitBreakerMaxDenials));
            OnPropertyChanged(nameof(CircuitBreakerMaxDenialsDecimal));
            OnPropertyChanged(nameof(IsOutboundDlpLockedByIt));
            OnPropertyChanged(nameof(IsInboundDlpLockedByIt));
            OnPropertyChanged(nameof(IsCircuitBreakerLockedByIt));
            OnPropertyChanged(nameof(IsMcpAllowlistLockedByIt));
            OnPropertyChanged(nameof(CanEditOutboundDlp));
            OnPropertyChanged(nameof(CanEditInboundDlp));
            OnPropertyChanged(nameof(CanEditCircuitBreaker));
            OnPropertyChanged(nameof(CanEditMcpAllowlist));
            OnLicenseOrPolicyReloaded();
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _enterprise.PropertyChanged -= OnEnterprisePropertyChanged;
    }
}
