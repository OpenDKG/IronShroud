// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

public sealed partial class DlpPackItemViewModel : ObservableObject
{
    public DlpPackItemViewModel(EnterpriseDlpPack pack, bool isSelected)
    {
        Pack = pack;
        _isSelected = isSelected;
    }

    public EnterpriseDlpPack Pack { get; }
    public string Id => Pack.Id;
    public string Title => Pack.Title;
    public string Subtitle => Pack.Subtitle;
    public string ComplianceTags => Pack.ComplianceTags;
    public string RuleCountText => $"{Pack.Rules.Count} rules";

    [ObservableProperty]
    private bool _isSelected;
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
/// 2-Way PII DLP + Industry DLP Policy Packs, Shadow AI &amp; Approved MCP Allowlist governance,
/// and 1-Click tamper-evident Compliance Evidence Bundle (.zip) export.
/// </summary>
public sealed partial class EnterpriseCompliancePageViewModel : PageViewModel, IDisposable
{
    private readonly IUserInteraction _ui;
    private readonly EnterprisePageViewModel _enterprise;
    private readonly DeviceShieldPageViewModel _deviceShield;
    private readonly Func<(bool FirewallOn, bool PrivacyOn, bool ThreatBlockOn, int Blocks24h)>? _getLivePosture;
    private readonly HashSet<string> _approvedServers = new(StringComparer.OrdinalIgnoreCase);
    private bool _disposed;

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
        : base("Policies & Compliance", "Industry DLP packs, Approved MCP Allowlist & EU AI Act / NIS2 / DORA ECDSA-attested Compliance bundles", "C")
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
        ScanLocalMcpAssets();

        _enterprise.PropertyChanged += OnEnterprisePropertyChanged;
    }

    public ObservableCollection<DlpPackItemViewModel> DlpPacks { get; } = [];
    public ObservableCollection<DiscoveredMcpAssetItemViewModel> DiscoveredMcpAssets { get; } = [];

    public bool IsEnterpriseUnlocked => _enterprise.IsEnterpriseUnlocked;
    public bool IsCommunityMode => _enterprise.IsCommunityMode;
    public bool HasFeedback => !string.IsNullOrWhiteSpace(FeedbackText);
    public bool HasDiscoveredMcpAssets => DiscoveredMcpAssets.Count > 0;
    public bool HasNoDiscoveredMcpAssets => DiscoveredMcpAssets.Count == 0;
    public bool HasLastBundle => !string.IsNullOrWhiteSpace(LastBundlePath);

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

    public int CircuitBreakerMaxDenials
    {
        get => _enterprise.CircuitBreakerMaxDenials;
        set
        {
            if (_enterprise.CircuitBreakerMaxDenials != value)
            {
                _enterprise.CircuitBreakerMaxDenials = value;
                OnPropertyChanged();
            }
        }
    }

    public bool IsOutboundDlpLockedByIt => _enterprise.CurrentManagedPolicy.IsEnforced && _enterprise.CurrentManagedPolicy.ForceOutboundPiiDlp;
    public bool IsInboundDlpLockedByIt => _enterprise.CurrentManagedPolicy.IsEnforced && _enterprise.CurrentManagedPolicy.ForceInboundPiiDlp;
    public bool IsCircuitBreakerLockedByIt => _enterprise.CurrentManagedPolicy.IsEnforced && _enterprise.CurrentManagedPolicy.EnforceCircuitBreaker;
    public bool IsMcpAllowlistLockedByIt => _enterprise.CurrentManagedPolicy.IsEnforced && _enterprise.CurrentManagedPolicy.EnforceApprovedMcpOnly;

    public bool CanEditOutboundDlp => IsEnterpriseUnlocked && !IsOutboundDlpLockedByIt;
    public bool CanEditInboundDlp => IsEnterpriseUnlocked && !IsInboundDlpLockedByIt;
    public bool CanEditCircuitBreaker => IsEnterpriseUnlocked && !IsCircuitBreakerLockedByIt;
    public bool CanEditMcpAllowlist => IsEnterpriseUnlocked && !IsMcpAllowlistLockedByIt;

    public string DlpRulesPathText => EnterpriseDlpPacks.DefaultDlpRulesPath();
    public string McpAllowlistPathText => ApprovedMcpAllowlistStore.DefaultAllowlistPath();
    public string ComplianceOutputDirText => ComplianceEvidencePackBuilder.DefaultOutputDirectory();

    partial void OnFeedbackTextChanged(string value) => OnPropertyChanged(nameof(HasFeedback));
    partial void OnLastBundlePathChanged(string value) => OnPropertyChanged(nameof(HasLastBundle));

    partial void OnEnforceApprovedMcpOnlyChanged(bool value)
    {
        if (IsEnterpriseUnlocked)
        {
            PersistMcpAllowlist(quiet: true);
        }
    }

    [RelayCommand]
    private void SaveDlpSettings()
    {
        if (!IsEnterpriseUnlocked)
        {
            FeedbackText = "Activate a valid Enterprise license key in License & Fleet first.";
            return;
        }

        _enterprise.SaveAdminPolicyCommand.Execute(null);
        FeedbackText = string.IsNullOrWhiteSpace(_enterprise.FeedbackText)
            ? "Saved 2-Way PII DLP and Circuit Breaker policy."
            : _enterprise.FeedbackText;
    }

    [RelayCommand]
    private void ApplySelectedDlpPacks()
    {
        if (!IsEnterpriseUnlocked)
        {
            FeedbackText = "Activate a valid Enterprise license key in License & Fleet to apply Industry DLP packs.";
            return;
        }

        var selectedIds = DlpPacks.Where(p => p.IsSelected).Select(p => p.Id).ToArray();
        var (saved, pathOrError, ruleCount) = EnterpriseDlpPacks.SaveSelectedPacks(selectedIds);
        FeedbackText = saved
            ? $"Applied {selectedIds.Length} industry DLP pack(s) ({ruleCount} ReDoS-proof rules) to {pathOrError}."
            : $"Failed to save DLP packs: {pathOrError}";
    }

    [RelayCommand]
    private void ScanLocalMcpAssets()
    {
        var state = BuildAllowlistState();
        var found = ApprovedMcpAllowlistStore.DiscoverLocalMcpAssets(state);

        DiscoveredMcpAssets.Clear();
        foreach (var item in found)
        {
            DiscoveredMcpAssets.Add(new DiscoveredMcpAssetItemViewModel(item));
        }

        var approvedCount = DiscoveredMcpAssets.Count(m => m.IsApproved);
        McpSummaryText = DiscoveredMcpAssets.Count == 0
            ? "No local MCP servers discovered in Claude, Cursor, Windsurf, Antigravity, or VS Code configs."
            : $"Discovered {DiscoveredMcpAssets.Count} MCP server(s) locally ({approvedCount} approved, {DiscoveredMcpAssets.Count - approvedCount} unapproved).";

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

        if (!IsEnterpriseUnlocked)
        {
            FeedbackText = "Activate a valid Enterprise license key in License & Fleet to manage the Approved MCP Allowlist.";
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
    private void ExportComplianceBundle()
    {
        if (!IsEnterpriseUnlocked)
        {
            FeedbackText = "1-Click Compliance Evidence Bundle export requires an active Enterprise license.";
            return;
        }

        var posture = _getLivePosture?.Invoke() ?? (FirewallOn: false, PrivacyOn: false, ThreatBlockOn: false, Blocks24h: 0);
        var osPosture = OsHardeningAuditor.RunAuditWithScore();
        var activePacks = DlpPacks.Where(p => p.IsSelected).Select(p => p.Id).ToArray();
        var allowlistState = BuildAllowlistState();
        var assets = DiscoveredMcpAssets.Select(m => m.Asset with { IsApproved = m.IsApproved }).ToArray();

        var neuralGuardOn = new NeuralGuardSettingsStore().Load().Enabled || _enterprise.CurrentManagedPolicy.ForceNeuralGuardOn;
        var input = new ComplianceEvidenceInput(
            License: _enterprise.CurrentLicense,
            ManagedPolicy: _enterprise.CurrentManagedPolicy,
            FirewallOn: posture.FirewallOn,
            PrivacyOn: posture.PrivacyOn,
            ThreatBlockOn: posture.ThreatBlockOn,
            Blocks24h: posture.Blocks24h,
            OutboundPiiDlp: EnforceOutboundDlp,
            InboundPiiDlp: EnforceInboundDlp,
            SemanticShield: EnforceSemanticShield,
            CircuitBreakerMaxDenials: CircuitBreakerMaxDenials,
            ActiveDlpPacks: activePacks,
            McpAllowlist: allowlistState,
            DiscoveredMcpAssets: assets,
            OsPosture: osPosture,
            VaultSecretCount: _deviceShield.VaultEntries.Count,
            NeuralGuardOn: neuralGuardOn);

        var result = ComplianceEvidencePackBuilder.ExportZipBundle(input);
        FeedbackText = result.Message;
        if (result.Succeeded)
        {
            LastBundlePath = result.BundlePath;
        }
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
        if (_enterprise.CurrentManagedPolicy.IsEnforced && _enterprise.CurrentManagedPolicy.ActiveDlpPacks.Count > 0)
        {
            foreach (var p in _enterprise.CurrentManagedPolicy.ActiveDlpPacks)
            {
                saved.Add(p);
            }
        }

        DlpPacks.Clear();
        foreach (var pack in EnterpriseDlpPacks.All)
        {
            DlpPacks.Add(new DlpPackItemViewModel(pack, saved.Contains(pack.Id)));
        }
    }

    private void LoadMcpAllowlist()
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
            or nameof(EnterprisePageViewModel.CurrentManagedPolicy)
            or nameof(EnterprisePageViewModel.EnforceOutboundDlp)
            or nameof(EnterprisePageViewModel.EnforceInboundDlp)
            or nameof(EnterprisePageViewModel.EnforceSemanticShield)
            or nameof(EnterprisePageViewModel.CircuitBreakerMaxDenials))
        {
            if (IsMcpAllowlistLockedByIt && !EnforceApprovedMcpOnly)
            {
                EnforceApprovedMcpOnly = true;
            }

            OnPropertyChanged(nameof(IsEnterpriseUnlocked));
            OnPropertyChanged(nameof(IsCommunityMode));
            OnPropertyChanged(nameof(EnforceOutboundDlp));
            OnPropertyChanged(nameof(EnforceInboundDlp));
            OnPropertyChanged(nameof(EnforceSemanticShield));
            OnPropertyChanged(nameof(CircuitBreakerMaxDenials));
            OnPropertyChanged(nameof(IsOutboundDlpLockedByIt));
            OnPropertyChanged(nameof(IsInboundDlpLockedByIt));
            OnPropertyChanged(nameof(IsCircuitBreakerLockedByIt));
            OnPropertyChanged(nameof(IsMcpAllowlistLockedByIt));
            OnPropertyChanged(nameof(CanEditOutboundDlp));
            OnPropertyChanged(nameof(CanEditInboundDlp));
            OnPropertyChanged(nameof(CanEditCircuitBreaker));
            OnPropertyChanged(nameof(CanEditMcpAllowlist));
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
