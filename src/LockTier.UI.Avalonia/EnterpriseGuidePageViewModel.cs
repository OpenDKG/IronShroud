// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Core;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Enterprise Tab 3 — Interactive Deployment Kit for IT administrators.
/// Generates ready-to-deploy managed-policy.json, Intune Win32 PowerShell,
/// macOS Jamf bash, Linux Ansible playbook, Fleet Docker Compose, and GitHub Actions CI YAML.
/// </summary>
public sealed partial class EnterpriseGuidePageViewModel : PageViewModel
{
    private readonly IUserInteraction _ui;
    private GeneratedDeploymentKit _kit;

    [ObservableProperty]
    private string _selectedPreset = "Standard AI DevSecOps";

    [ObservableProperty]
    private string _fleetEndpoint = "https://fleet.company.internal:8443";

    [ObservableProperty]
    private bool _lockFirewallOn = true;

    [ObservableProperty]
    private bool _lockPrivacyDnsOn = true;

    [ObservableProperty]
    private bool _forceStrictOffline;

    [ObservableProperty]
    private bool _forceOutboundPiiDlp = true;

    [ObservableProperty]
    private bool _forceInboundPiiDlp = true;

    [ObservableProperty]
    private bool _enforceApprovedMcpOnly;

    [ObservableProperty]
    private bool _suppressUserPrompts;

    [ObservableProperty]
    private bool _forceNeuralGuardOn = true;

    [ObservableProperty]
    private string _allowedRelayHost = string.Empty;

    [ObservableProperty]
    private int _circuitBreakerMaxDenials = 5;

    [ObservableProperty]
    private string _editablePolicyJson = string.Empty;

    [ObservableProperty]
    private string _feedbackText = string.Empty;

    public EnterpriseGuidePageViewModel(IUserInteraction? ui = null)
        : base("Deployment Kit", "Interactive MDM policy generator, Intune/Jamf/Ansible scripts & CI/CD audit", "D")
    {
        _ui = ui ?? new NullUserInteraction();
        _kit = BuildKit();
        _editablePolicyJson = _kit.ManagedPolicyJson;
    }

    public bool HasFeedback => !string.IsNullOrWhiteSpace(FeedbackText);

    public string MachineLicensePath => LockTierLicenseVerifier.DefaultMachineLicensePath();
    public string ManagedPolicyPath => EnterpriseManagedPolicy.DefaultPolicyPath();

    public string ManagedPolicySampleJson => _kit.ManagedPolicyJson;
    public string IntunePowerShellScript => _kit.IntunePowerShellScript;
    public string JamfBashScript => _kit.JamfBashScript;
    public string LinuxAnsiblePlaybook => _kit.LinuxAnsiblePlaybook;
    public string FleetDockerCmd => _kit.FleetDockerCompose;
    public string GitHubActionsCiYaml => _kit.GitHubActionsCiYaml;

    public decimal? CircuitBreakerMaxDenialsDecimal
    {
        get => CircuitBreakerMaxDenials;
        set
        {
            var next = Math.Clamp((int)Math.Round(value ?? 5m), 1, 100);
            if (CircuitBreakerMaxDenials != next)
            {
                CircuitBreakerMaxDenials = next;
                OnPropertyChanged();
            }
        }
    }

    // Kept for backwards compatibility with existing callers/tests.
    public string SilentInstallWindowsCmd =>
        "LockTier-Setup.exe /silent --accept-risk --no-launch --enterprise --license-file \"C:\\deploy\\license.key\" --policy-file \"C:\\deploy\\managed-policy.json\"";

    public string OrgScanCmd =>
        "locktier scan-org C:\\repos --json > shadow-ai-audit.json";

    partial void OnFeedbackTextChanged(string value) => OnPropertyChanged(nameof(HasFeedback));
    partial void OnFleetEndpointChanged(string value) => RegenerateKit();
    partial void OnLockFirewallOnChanged(bool value) => RegenerateKit();
    partial void OnLockPrivacyDnsOnChanged(bool value) => RegenerateKit();
    partial void OnForceStrictOfflineChanged(bool value) => RegenerateKit();
    partial void OnForceOutboundPiiDlpChanged(bool value) => RegenerateKit();
    partial void OnForceInboundPiiDlpChanged(bool value) => RegenerateKit();
    partial void OnEnforceApprovedMcpOnlyChanged(bool value) => RegenerateKit();
    partial void OnSuppressUserPromptsChanged(bool value) => RegenerateKit();
    partial void OnForceNeuralGuardOnChanged(bool value) => RegenerateKit();
    partial void OnAllowedRelayHostChanged(string value) => RegenerateKit();
    partial void OnCircuitBreakerMaxDenialsChanged(int value)
    {
        OnPropertyChanged(nameof(CircuitBreakerMaxDenialsDecimal));
        RegenerateKit();
    }

    [RelayCommand]
    private void ApplyStandardPreset()
    {
        SelectedPreset = "Standard AI DevSecOps";
        LockFirewallOn = true;
        LockPrivacyDnsOn = true;
        ForceStrictOffline = false;
        ForceOutboundPiiDlp = true;
        ForceInboundPiiDlp = true;
        EnforceApprovedMcpOnly = false;
        SuppressUserPrompts = false;
        CircuitBreakerMaxDenials = 5;
        RegenerateKit();
        FeedbackText = "Applied preset: Standard AI DevSecOps.";
    }

    [RelayCommand]
    private void ApplyAirGappedPreset()
    {
        SelectedPreset = "Strict Air-Gapped";
        LockFirewallOn = true;
        LockPrivacyDnsOn = true;
        ForceStrictOffline = true;
        ForceOutboundPiiDlp = true;
        ForceInboundPiiDlp = true;
        EnforceApprovedMcpOnly = true;
        SuppressUserPrompts = true;
        CircuitBreakerMaxDenials = 3;
        RegenerateKit();
        FeedbackText = "Applied preset: Strict Air-Gapped (zero egress + Approved MCP Allowlist enforced).";
    }

    [RelayCommand]
    private void ApplyWeb3TreasuryPreset()
    {
        SelectedPreset = "Web3 Treasury";
        LockFirewallOn = true;
        LockPrivacyDnsOn = true;
        ForceStrictOffline = false;
        ForceOutboundPiiDlp = true;
        ForceInboundPiiDlp = true;
        EnforceApprovedMcpOnly = true;
        SuppressUserPrompts = true;
        CircuitBreakerMaxDenials = 3;
        RegenerateKit();
        FeedbackText = "Applied preset: Web3 Treasury (Engineering + Web3 Treasury DLP packs + MCP Allowlist).";
    }

    [RelayCommand]
    private Task CopyManagedPolicyAsync() => CopySnippetAsync(
        string.IsNullOrWhiteSpace(EditablePolicyJson) ? ManagedPolicySampleJson : EditablePolicyJson,
        "managed-policy.json");

    [RelayCommand]
    private Task CopyIntuneScriptAsync() => CopySnippetAsync(IntunePowerShellScript, "Intune PowerShell script");

    [RelayCommand]
    private Task CopyJamfScriptAsync() => CopySnippetAsync(JamfBashScript, "macOS Jamf bash script");

    [RelayCommand]
    private Task CopyAnsiblePlaybookAsync() => CopySnippetAsync(LinuxAnsiblePlaybook, "Linux Ansible playbook");

    [RelayCommand]
    private Task CopyFleetDockerAsync() => CopySnippetAsync(FleetDockerCmd, "Fleet Console Docker command");

    [RelayCommand]
    private Task CopyCiYamlAsync() => CopySnippetAsync(GitHubActionsCiYaml, "GitHub Actions CI YAML");

    [RelayCommand]
    private void ExportManagedPolicyFile()
    {
        try
        {
            var dir = Path.Combine(ComplianceEvidencePackBuilder.DefaultOutputDirectory(), "deployment-kit");
            if (StorageSafety.IsReparsePointInPath(dir))
            {
                FeedbackText = "Refused to export deployment kit into a symlinked directory.";
                return;
            }

            Directory.CreateDirectory(dir);
            if (StorageSafety.IsReparsePointInPath(dir))
            {
                FeedbackText = "Refused to export deployment kit into a symlinked directory.";
                return;
            }

            var jsonToSave = string.IsNullOrWhiteSpace(EditablePolicyJson) ? ManagedPolicySampleJson : EditablePolicyJson;
            try
            {
                using var _ = System.Text.Json.JsonDocument.Parse(jsonToSave);
            }
            catch (System.Text.Json.JsonException jex)
            {
                FeedbackText = $"Invalid JSON in managed-policy.json editor: {jex.Message}";
                return;
            }

            var path = Path.Combine(dir, "managed-policy.json");
            if (StorageSafety.IsReparsePointInPath(path))
            {
                FeedbackText = "Refused to overwrite symlinked managed-policy.json path.";
                return;
            }

            var tmp = $"{path}.{Guid.NewGuid():N}.tmp";
            File.WriteAllText(tmp, jsonToSave, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            if (StorageSafety.IsReparsePointInPath(path))
            {
                try { File.Delete(tmp); } catch { }
                FeedbackText = "Refused to overwrite symlinked managed-policy.json path.";
                return;
            }

            File.Move(tmp, path, overwrite: true);
            FeedbackText = $"Saved managed-policy.json to {path}";
        }
        catch (Exception ex)
        {
            FeedbackText = $"Could not export managed-policy.json: {ex.Message}";
        }
    }

    private async Task CopySnippetAsync(string content, string label)
    {
        try
        {
            await _ui.CopyTextAsync(content, CancellationToken.None).ConfigureAwait(true);
            FeedbackText = $"Copied {label} to clipboard.";
        }
        catch (Exception ex)
        {
            FeedbackText = $"Could not copy {label}: {ex.Message}";
        }
    }

    private GeneratedDeploymentKit BuildKit()
    {
        var packs = SelectedPreset switch
        {
            "Web3 Treasury" => new[] { "engineering", "web3-treasury" },
            "Strict Air-Gapped" => new[] { "engineering", "finance-pci" },
            _ => new[] { "engineering" },
        };

        return EnterpriseDeploymentKitGenerator.Generate(new DeploymentKitOptions(
            Preset: SelectedPreset,
            FleetEndpoint: FleetEndpoint,
            LockFirewallOn: LockFirewallOn,
            LockPrivacyDnsOn: LockPrivacyDnsOn,
            ForceStrictOffline: ForceStrictOffline,
            ForceOutboundPiiDlp: ForceOutboundPiiDlp,
            ForceInboundPiiDlp: ForceInboundPiiDlp,
            EnforceApprovedMcpOnly: EnforceApprovedMcpOnly,
            CircuitBreakerMaxDenials: CircuitBreakerMaxDenials,
            ActiveDlpPacks: packs,
            SuppressUserPrompts: SuppressUserPrompts,
            ForceNeuralGuardOn: ForceNeuralGuardOn,
            AllowedRelayHost: AllowedRelayHost));
    }

    private void RegenerateKit()
    {
        _kit = BuildKit();
        EditablePolicyJson = _kit.ManagedPolicyJson;
        OnPropertyChanged(nameof(ManagedPolicySampleJson));
        OnPropertyChanged(nameof(IntunePowerShellScript));
        OnPropertyChanged(nameof(JamfBashScript));
        OnPropertyChanged(nameof(LinuxAnsiblePlaybook));
        OnPropertyChanged(nameof(FleetDockerCmd));
        OnPropertyChanged(nameof(GitHubActionsCiYaml));
    }
}
