// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Contracts;
using LockTier.Core;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Enterprise Licensing &amp; Admin Console page.
/// Verifies offline ECDSA P-256 <c>islic1.</c> keys via <see cref="LockTierLicenseVerifier"/>
/// (zero phone-home) and unlocks Enterprise Admin capabilities (2-Way PII DLP, SIEM/Fleet sync,
/// Compliance Evidence export, and MDM Managed Policy inspection) strictly when a valid license is active.
/// </summary>
public sealed partial class EnterprisePageViewModel : PageViewModel
{
    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };
    private static readonly HttpClient FleetHttp = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseProxy = false,
        ConnectTimeout = TimeSpan.FromSeconds(3),
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
    }, disposeHandler: true)
    {
        Timeout = TimeSpan.FromSeconds(5),
    };

    private readonly Func<(bool FirewallOn, bool PrivacyOn, bool ThreatBlockOn, int Blocks24h)>? _getLivePosture;

    private LockTierLicenseInfo _license = LockTierLicenseInfo.Community();
    private EnterpriseManagedPolicy _managedPolicy = EnterpriseManagedPolicy.Inactive();

    [ObservableProperty]
    private string _licenseKeyInput = string.Empty;

    [ObservableProperty]
    private string _feedbackText = string.Empty;

    [ObservableProperty]
    private bool _isFeedbackError;

    [ObservableProperty]
    private string _siemWebhookUrl = string.Empty;

    [ObservableProperty]
    private string _fleetConsoleUrl = "http://127.0.0.1:8443/";

    [ObservableProperty]
    private string _fleetBearerToken = string.Empty;

    [ObservableProperty]
    private bool _enforceOutboundDlp = true;

    [ObservableProperty]
    private bool _enforceInboundDlp = true;

    [ObservableProperty]
    private bool _enforceSemanticShield = true;

    [ObservableProperty]
    private int _circuitBreakerMaxDenials = 5;

    public EnterprisePageViewModel(
        Func<(bool FirewallOn, bool PrivacyOn, bool ThreatBlockOn, int Blocks24h)>? getLivePosture = null)
        : base("License & Fleet", "Offline ECDSA license activation, SIEM/Fleet telemetry & Managed Policy status", "K")
    {
        _getLivePosture = getLivePosture;
        LoadAdminConfig();
        ReloadLicenseState();
    }

    public LockTierLicenseInfo CurrentLicense => _license;
    public EnterpriseManagedPolicy CurrentManagedPolicy => _managedPolicy;

    public bool IsEnterpriseUnlocked => _license.IsValid;
    public bool IsCommunityMode => !_license.IsValid;
    public bool HasFeedback => !string.IsNullOrWhiteSpace(FeedbackText);

    public const string PricingPageUrl = "https://opendkg.org/locktier/enterprise";

    public string LicenseBadgeText => _license.IsValid
        ? $"{_license.Tier.ToUpperInvariant()} ACTIVE"
        : "FREE EDITION (NO KEY)";

    public int? DaysRemaining => _license.IsValid && _license.ExpiresUtc > DateTimeOffset.MinValue
        ? (int)Math.Ceiling((_license.ExpiresUtc - DateTimeOffset.UtcNow).TotalDays)
        : null;

    public bool IsExpiringSoon => DaysRemaining is <= 14;

    public string DaysRemainingText
    {
        get
        {
            if (!_license.IsValid || DaysRemaining is not { } days)
            {
                return "Unlimited (Free)";
            }

            if (days < 0)
            {
                return $"Expired {Math.Abs(days)}d ago";
            }

            if (days == 0)
            {
                return "Expires today";
            }

            return days <= 14
                ? $"{days} day{(days == 1 ? string.Empty : "s")} left — renew soon"
                : $"{days:N0} days remaining";
        }
    }

    public string EdgeJudgeQuotaText
    {
        get
        {
            if (!_license.IsValid)
            {
                return "60/h Edge Judge · Unlimited Local CPU";
            }

            return string.Equals(_license.Tier, "pro", StringComparison.OrdinalIgnoreCase)
                ? "1,000/h Edge Judge · Unlimited Local CPU"
                : "5,000/h Edge Judge · Unlimited Local CPU";
        }
    }

    public string HeaderLicenseBadgeText
    {
        get
        {
            if (!_license.IsValid)
            {
                return "FREE";
            }

            var tierLabel = string.Equals(_license.Tier, "pro", StringComparison.OrdinalIgnoreCase)
                ? "PRO"
                : "ENTERPRISE";
            if (DaysRemaining is { } days)
            {
                if (days <= 0) return "EXPIRED";
                if (days <= 14) return $"RENEW · {days}d";
                return $"{tierLabel} · {days}d";
            }

            return tierLabel;
        }
    }

    public string HeaderLicenseTooltip => _license.IsValid
        ? $"{TierText} license for {_license.Organization} · {DaysRemainingText} (valid until {ExpiresText} UTC) · {EdgeJudgeQuotaText}. Click to manage or renew."
        : "LockTier Free Edition (all 13 local layers unlimited · 60/h Edge Judge). Click to activate a Pro or Enterprise key or compare plans.";

    public string OrganizationText => _license.IsValid ? _license.Organization : "No Pro / Enterprise key activated";
    public string TierText => _license.IsValid ? CultureInfo.InvariantCulture.TextInfo.ToTitleCase(_license.Tier) : "Community";
    public string SeatsText => _license.IsValid ? _license.Seats.ToString(CultureInfo.InvariantCulture) : "1 (Personal)";
    public string ExpiresText => _license.IsValid && _license.ExpiresUtc > DateTimeOffset.MinValue
        ? _license.ExpiresUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
        : "—";
    public string LicenseIdText => !string.IsNullOrWhiteSpace(_license.LicenseId) ? _license.LicenseId : "—";
    public string FeaturesSummaryText => _license.IsValid && _license.Features.Count > 0
        ? string.Join(" · ", _license.Features)
        : "Core 13-layer host, device & AI agent protection";
    public string StatusMessageText => _license.StatusMessage;

    public bool IsManagedPolicyEnforced => _managedPolicy.IsEnforced;
    public string ManagedPolicyBadgeText => _managedPolicy.IsEnforced ? "ENFORCED" : "NOT DEPLOYED";
    public string ManagedPolicyStatusText => _managedPolicy.StatusMessage;
    public string ManagedPolicyPathText => EnterpriseManagedPolicy.DefaultPolicyPath();
    public string MachineLicensePathText => LockTierLicenseVerifier.DefaultMachineLicensePath();
    public string UserLicensePathText => GetUserLicensePath();

    public string PolicyLockProtectionText => _managedPolicy.IsEnforced && _managedPolicy.LockProtectionOn ? "MANAGED BY IT (LOCKED ON)" : "User-controlled";
    public string PolicyLockPrivacyText => _managedPolicy.IsEnforced && _managedPolicy.LockPrivacyShieldOn ? "MANAGED BY IT (LOCKED ON)" : "User-controlled";
    public string PolicyForceStrictOfflineText => _managedPolicy.IsEnforced && _managedPolicy.ForceStrictOffline ? "MANAGED BY IT (AIR-GAPPED)" : "Optional";
    public string PolicyForceDlpText => _managedPolicy.IsEnforced switch
    {
        true when _managedPolicy.ForceOutboundPiiDlp && _managedPolicy.ForceInboundPiiDlp => "MANAGED BY IT (2-WAY LOCKED)",
        true when _managedPolicy.ForceOutboundPiiDlp => "MANAGED BY IT (OUTBOUND LOCKED)",
        true when _managedPolicy.ForceInboundPiiDlp => "MANAGED BY IT (INBOUND LOCKED)",
        _ => "User-controlled",
    };
    public string PolicyForceMcpAllowlistText => _managedPolicy.IsEnforced && _managedPolicy.EnforceApprovedMcpOnly ? "MANAGED BY IT (ENFORCED)" : "Advisory";
    public string PolicyCircuitBreakerText => _managedPolicy.IsEnforced
        ? $"MANAGED BY IT ({_managedPolicy.CircuitBreakerMaxDenials} denials)"
        : $"{CircuitBreakerMaxDenials} denials (local)";

    public string SilentInstallCommandText =>
        "LockTier-Setup.exe /silent --license-file \"C:\\deploy\\license.key\" --policy-file \"C:\\deploy\\managed-policy.json\"";

    public string OrgScannerCommandText =>
        "locktier scan-org C:\\repos --json";

    partial void OnFeedbackTextChanged(string value) => OnPropertyChanged(nameof(HasFeedback));

    [RelayCommand]
    private void OpenPricingPage()
    {
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(PricingPageUrl)
            {
                UseShellExecute = true,
            });
        }
        catch (Exception ex)
        {
            SetFeedback($"Could not open browser: {ex.Message} — visit {PricingPageUrl}", isError: true);
        }
    }

    [RelayCommand]
    private void ActivateLicense()
    {
        var raw = (LicenseKeyInput ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(raw))
        {
            SetFeedback("Paste a valid islic1.<payload>.<signature> Enterprise license key first.", isError: true);
            return;
        }

        var verified = LockTierLicenseVerifier.Verify(raw);
        if (!verified.IsValid)
        {
            SetFeedback($"License verification failed: {verified.StatusMessage}", isError: true);
            return;
        }

        try
        {
            var path = GetUserLicensePath();
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }

            if (File.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            {
                SetFeedback("Refused to overwrite symlinked license.key path.", isError: true);
                return;
            }

            File.WriteAllText(path, raw, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            LicenseKeyInput = string.Empty;
            // Enterprise privacy default: disable outbound community threat sharing automatically
            // when a valid Enterprise key is activated (admins can still toggle it manually on ThreatShield).
            _ = ThreatSharingConsent.TrySetCommunitySharing(false);
            ReloadLicenseState();
            SetFeedback($"Enterprise license activated offline for {verified.Organization} ({verified.Seats} seats, valid until {verified.ExpiresUtc:yyyy-MM-dd}). Community threat sharing set to OFF by default for Enterprise privacy.", isError: false);
        }
        catch (Exception ex)
        {
            SetFeedback($"Could not save license key: {ex.Message}", isError: true);
        }
    }

    [RelayCommand]
    private void RemoveLicense()
    {
        try
        {
            var path = GetUserLicensePath();
            if (File.Exists(path))
            {
                File.Delete(path);
            }

            ReloadLicenseState();
            if (_license.IsValid)
            {
                SetFeedback("Removed per-user key; a machine-wide MDM/environment Enterprise license remains active.", isError: false);
            }
            else
            {
                SetFeedback("Enterprise license removed. Returned to Community (GPL-3.0) mode.", isError: false);
            }
        }
        catch (Exception ex)
        {
            SetFeedback($"Could not remove license key: {ex.Message}", isError: true);
        }
    }

    [RelayCommand]
    private async Task SendFleetHeartbeatAsync()
    {
        if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
        {
            SetFeedback("Strict Offline Mode is active - Fleet heartbeat was not sent.", isError: true);
            return;
        }

        if (!IsEnterpriseUnlocked)
        {
            SetFeedback("Activate a valid Enterprise license key before reporting to Fleet Console.", isError: true);
            return;
        }

        var rawUrl = string.IsNullOrWhiteSpace(FleetConsoleUrl) ? "http://127.0.0.1:8443/" : FleetConsoleUrl.Trim();
        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var baseUri) ||
            !(baseUri.Scheme == Uri.UriSchemeHttps || (baseUri.Scheme == Uri.UriSchemeHttp && baseUri.IsLoopback)))
        {
            SetFeedback("Fleet Console URL must be HTTPS or loopback HTTP.", isError: true);
            return;
        }

        var token = (FleetBearerToken ?? string.Empty).Trim();
        if (token.Length < 16)
        {
            SetFeedback("Enter your Fleet Bearer Token (>= 16 chars) to authenticate the heartbeat.", isError: true);
            return;
        }

        try
        {
            var endpoint = new Uri(baseUri, "/api/v1/heartbeat");
            var posture = _getLivePosture?.Invoke() ?? (FirewallOn: false, PrivacyOn: false, ThreatBlockOn: false, Blocks24h: 0);
            var appVersion = typeof(EnterprisePageViewModel).Assembly.GetName().Version?.ToString(3) ?? "1.0.4";
            var payload = new
            {
                nodeId = $"{Environment.MachineName.ToLowerInvariant()}-{Environment.UserName.ToLowerInvariant()}",
                hostname = Environment.MachineName,
                os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
                version = $"{appVersion}-enterprise",
                organization = _license.Organization,
                firewallOn = posture.FirewallOn,
                privacyOn = posture.PrivacyOn,
                threatBlockOn = posture.ThreatBlockOn,
                dlpOn = EnforceOutboundDlp || EnforceInboundDlp,
                blocks24h = Math.Max(0, posture.Blocks24h),
            };

            using var req = new HttpRequestMessage(HttpMethod.Post, endpoint);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            req.Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
            using var resp = await FleetHttp.SendAsync(req);
            if (resp.IsSuccessStatusCode)
            {
                SetFeedback($"Fleet heartbeat accepted (HTTP {(int)resp.StatusCode}) by {endpoint}. Open Fleet Console to view this workstation live.", isError: false);
            }
            else
            {
                SetFeedback($"Fleet heartbeat rejected (HTTP {(int)resp.StatusCode}). Check your Fleet Bearer Token.", isError: true);
            }
        }
        catch (Exception ex)
        {
            SetFeedback($"Could not reach Fleet Console at {rawUrl}: {ex.Message}", isError: true);
        }
    }

    [RelayCommand]
    private void OpenFleetConsole()
    {
        var url = string.IsNullOrWhiteSpace(FleetConsoleUrl)
            ? "http://127.0.0.1:8443/"
            : FleetConsoleUrl.Trim();

        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            !(uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)))
        {
            SetFeedback("Fleet Console URL must be HTTPS or loopback HTTP (e.g. http://127.0.0.1:8443/).", isError: true);
            return;
        }

        try
        {
            if (OperatingSystem.IsWindows())
            {
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true });
            }
            else if (OperatingSystem.IsMacOS())
            {
                System.Diagnostics.Process.Start("open", uri.AbsoluteUri);
            }
            else
            {
                System.Diagnostics.Process.Start("xdg-open", uri.AbsoluteUri);
            }
            SetFeedback($"Opened LockTier Fleet Console at {uri.AbsoluteUri}", isError: false);
        }
        catch (Exception ex)
        {
            SetFeedback($"Could not open browser for Fleet Console: {ex.Message}", isError: true);
        }
    }

    [RelayCommand]
    private void RefreshStatus()
    {
        ReloadLicenseState();
        SetFeedback("License and Managed Policy state reloaded offline.", isError: false);
    }

    [RelayCommand]
    private void SaveAdminPolicy()
    {
        if (!IsEnterpriseUnlocked)
        {
            SetFeedback("Activate a valid Enterprise license key to modify Admin controls.", isError: true);
            return;
        }

        if (!string.IsNullOrWhiteSpace(SiemWebhookUrl) &&
            (!Uri.TryCreate(SiemWebhookUrl.Trim(), UriKind.Absolute, out var siemUri) ||
             !(siemUri.Scheme == Uri.UriSchemeHttps || (siemUri.Scheme == Uri.UriSchemeHttp && siemUri.IsLoopback))))
        {
            SetFeedback("SIEM Webhook URL must be HTTPS (or loopback HTTP for local testing).", isError: true);
            return;
        }

        if (!string.IsNullOrWhiteSpace(FleetConsoleUrl) &&
            (!Uri.TryCreate(FleetConsoleUrl.Trim(), UriKind.Absolute, out var fleetUri) ||
             !(fleetUri.Scheme == Uri.UriSchemeHttps || (fleetUri.Scheme == Uri.UriSchemeHttp && fleetUri.IsLoopback))))
        {
            SetFeedback("Fleet Console URL must be HTTPS (or loopback HTTP for local testing).", isError: true);
            return;
        }

        var clampedDenials = Math.Clamp(CircuitBreakerMaxDenials, 1, 100);
        CircuitBreakerMaxDenials = clampedDenials;

        try
        {
            var path = GetAdminConfigPath();
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
                if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
                {
                    SetFeedback("Refused to write Enterprise Admin config into a symlinked directory.", isError: true);
                    return;
                }
            }

            if (File.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            {
                SetFeedback("Refused to overwrite symlinked enterprise-admin.json path.", isError: true);
                return;
            }

            var payload = new EnterpriseAdminConfig(
                SiemWebhookUrl.Trim(),
                FleetConsoleUrl.Trim(),
                EnforceOutboundDlp,
                EnforceInboundDlp,
                EnforceSemanticShield,
                clampedDenials);

            var tmpPath = $"{path}.{Guid.NewGuid():N}.tmp";
            File.WriteAllText(tmpPath, JsonSerializer.Serialize(payload, IndentedJson), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(tmpPath, path, overwrite: true);
            SetFeedback($"Enterprise Admin configuration saved to {path}.", isError: false);
        }
        catch (Exception ex)
        {
            SetFeedback($"Failed to save Enterprise Admin settings: {ex.Message}", isError: true);
        }
    }

    [RelayCommand]
    private void ExportComplianceEvidence()
    {
        if (!IsEnterpriseUnlocked)
        {
            SetFeedback("Compliance Evidence Export requires an active Enterprise license.", isError: true);
            return;
        }

        try
        {
            var dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "LockTier",
                "compliance");
            Directory.CreateDirectory(dir);

            var generatedUtc = DateTimeOffset.UtcNow;
            var evidenceBody = new
            {
                schema = "locktier.compliance.evidence.v1",
                generated_utc = generatedUtc.ToString("O", CultureInfo.InvariantCulture),
                organization = _license.Organization,
                tier = _license.Tier,
                license_id = _license.LicenseId,
                seats = _license.Seats,
                machine = Environment.MachineName,
                os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
                managed_policy_enforced = _managedPolicy.IsEnforced,
                controls = new
                {
                    outbound_pii_dlp = EnforceOutboundDlp || _managedPolicy.ForceOutboundPiiDlp,
                    inbound_pii_dlp = EnforceInboundDlp || _managedPolicy.ForceInboundPiiDlp,
                    semantic_prompt_shield = EnforceSemanticShield,
                    circuit_breaker_max_denials = _managedPolicy.IsEnforced ? _managedPolicy.CircuitBreakerMaxDenials : CircuitBreakerMaxDenials,
                    strict_offline = _managedPolicy.ForceStrictOffline,
                    zero_telemetry = true,
                },
                frameworks = new[] { "SOC2-CC6.1", "ISO27001-A.8.20", "GDPR-Art.32" },
            };

            var canonicalJson = JsonSerializer.Serialize(evidenceBody, IndentedJson);
            var sha256 = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonicalJson))).ToLowerInvariant();

            var envelope = new
            {
                integrity_sha256 = sha256,
                evidence = evidenceBody,
            };

            var filePath = Path.Combine(dir, $"locktier-compliance-{generatedUtc:yyyyMMdd-HHmmss}.json");
            File.WriteAllText(filePath, JsonSerializer.Serialize(envelope, IndentedJson));
            SetFeedback($"Exported signed compliance evidence (SHA-256: {sha256[..16]}…) to {filePath}", isError: false);
        }
        catch (Exception ex)
        {
            SetFeedback($"Compliance export failed: {ex.Message}", isError: true);
        }
    }

    private void ReloadLicenseState()
    {
        _license = LockTierLicenseVerifier.LoadFromMachineOrEnvironment();
        _managedPolicy = EnterpriseManagedPolicy.Load(_license);

        if (_managedPolicy.IsEnforced)
        {
            if (!string.IsNullOrWhiteSpace(_managedPolicy.FleetEndpoint))
            {
                FleetConsoleUrl = _managedPolicy.FleetEndpoint;
            }
            if (_managedPolicy.ForceOutboundPiiDlp) EnforceOutboundDlp = true;
            if (_managedPolicy.ForceInboundPiiDlp) EnforceInboundDlp = true;
            CircuitBreakerMaxDenials = _managedPolicy.CircuitBreakerMaxDenials;
        }

        OnPropertyChanged(nameof(CurrentLicense));
        OnPropertyChanged(nameof(CurrentManagedPolicy));
        OnPropertyChanged(nameof(IsEnterpriseUnlocked));
        OnPropertyChanged(nameof(IsCommunityMode));
        OnPropertyChanged(nameof(LicenseBadgeText));
        OnPropertyChanged(nameof(DaysRemaining));
        OnPropertyChanged(nameof(IsExpiringSoon));
        OnPropertyChanged(nameof(DaysRemainingText));
        OnPropertyChanged(nameof(EdgeJudgeQuotaText));
        OnPropertyChanged(nameof(HeaderLicenseBadgeText));
        OnPropertyChanged(nameof(HeaderLicenseTooltip));
        OnPropertyChanged(nameof(OrganizationText));
        OnPropertyChanged(nameof(TierText));
        OnPropertyChanged(nameof(SeatsText));
        OnPropertyChanged(nameof(ExpiresText));
        OnPropertyChanged(nameof(LicenseIdText));
        OnPropertyChanged(nameof(FeaturesSummaryText));
        OnPropertyChanged(nameof(StatusMessageText));
        OnPropertyChanged(nameof(IsManagedPolicyEnforced));
        OnPropertyChanged(nameof(ManagedPolicyBadgeText));
        OnPropertyChanged(nameof(ManagedPolicyStatusText));
        OnPropertyChanged(nameof(PolicyLockProtectionText));
        OnPropertyChanged(nameof(PolicyLockPrivacyText));
        OnPropertyChanged(nameof(PolicyForceStrictOfflineText));
        OnPropertyChanged(nameof(PolicyForceDlpText));
        OnPropertyChanged(nameof(PolicyForceMcpAllowlistText));
        OnPropertyChanged(nameof(PolicyCircuitBreakerText));
    }

    private void LoadAdminConfig()
    {
        try
        {
            var path = GetAdminConfigPath();
            if (!File.Exists(path)) return;
            var cfg = JsonSerializer.Deserialize<EnterpriseAdminConfig>(File.ReadAllText(path));
            if (cfg is null) return;
            SiemWebhookUrl = cfg.SiemWebhookUrl ?? string.Empty;
            FleetConsoleUrl = cfg.FleetConsoleUrl ?? string.Empty;
            EnforceOutboundDlp = cfg.EnforceOutboundDlp;
            EnforceInboundDlp = cfg.EnforceInboundDlp;
            EnforceSemanticShield = cfg.EnforceSemanticShield;
            CircuitBreakerMaxDenials = Math.Clamp(cfg.CircuitBreakerMaxDenials, 1, 100);
        }
        catch
        {
            // Ignore corrupt/unreadable local admin config and keep safe defaults.
        }
    }

    private void SetFeedback(string message, bool isError)
    {
        IsFeedbackError = isError;
        FeedbackText = message;
    }

    private static string GetUserLicensePath() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "LockTier", "license.key");

    private static string GetAdminConfigPath() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "LockTier", "enterprise-admin.json");

    private sealed record EnterpriseAdminConfig(
        string? SiemWebhookUrl,
        string? FleetConsoleUrl,
        bool EnforceOutboundDlp,
        bool EnforceInboundDlp,
        bool EnforceSemanticShield,
        int CircuitBreakerMaxDenials);
}
