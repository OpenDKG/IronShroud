// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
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
/// (zero phone-home) and unlocks Pro / Team / Enterprise capabilities strictly according to
/// the active signed license's features and modules.
/// </summary>
public sealed partial class EnterprisePageViewModel : PageViewModel, IDisposable
{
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

    private static readonly TimeSpan FleetHeartbeatInterval = TimeSpan.FromMinutes(5);

    private readonly Func<(bool FirewallOn, bool PrivacyOn, bool ThreatBlockOn, int Blocks24h)>? _getLivePosture;
    private readonly IUserInteraction? _ui;
    private readonly IApiKeyProtector? _apiKeyProtector;
    private readonly Action? _openDeploymentKit;
    private readonly IUiTimer? _fleetHeartbeatTimer;
    private bool _disposed;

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
        Func<(bool FirewallOn, bool PrivacyOn, bool ThreatBlockOn, int Blocks24h)>? getLivePosture = null,
        IUserInteraction? ui = null,
        IApiKeyProtector? apiKeyProtector = null,
        IUiTimerFactory? timers = null,
        Action? openDeploymentKit = null)
        : base("License & Fleet", "Offline ECDSA license activation, SIEM/Fleet telemetry & Managed Policy status", "K")
    {
        _getLivePosture = getLivePosture;
        _ui = ui;
        _apiKeyProtector = apiKeyProtector;
        _openDeploymentKit = openDeploymentKit;

        LoadAdminConfig();
        ReloadLicenseState();

        if (timers is not null)
        {
            _fleetHeartbeatTimer = timers.Create(FleetHeartbeatInterval);
            _fleetHeartbeatTimer.Tick += OnFleetHeartbeatTimerTick;
            _fleetHeartbeatTimer.Start();
        }
    }

    public LockTierLicenseInfo CurrentLicense => _license;
    public EnterpriseManagedPolicy CurrentManagedPolicy => _managedPolicy;

    public bool IsEnterpriseUnlocked => _license.IsValid;
    public bool IsCommunityMode => !_license.IsValid;
    public bool HasFeedback => !string.IsNullOrWhiteSpace(FeedbackText);
    public bool CanOpenDeploymentKit => _openDeploymentKit is not null;

    // Granular per-tier / per-feature entitlement gates (Free -> Pro -> Team -> Enterprise)
    public bool HasPiiDlp => _license.IsValid &&
        (_license.HasFeature("pii-dlp") || _license.HasModule("pii-dlp") || IsEnterpriseTier);

    public bool HasCustomDlpRules => _license.IsValid &&
        (_license.HasFeature("custom-rules") || _license.HasModule("custom-rules") || IsEnterpriseTier);

    public bool HasSiemExport => _license.HasSiemExportEntitlement;

    public bool HasFleetAccess => _license.IsValid &&
        (_license.HasFeature("fleet") || _license.HasModule("fleet") || IsEnterpriseTier);

    public bool HasFleetOrSiemAccess => HasFleetAccess || HasSiemExport;

    public bool HasManagedPolicy => _license.IsValid &&
        (_license.HasFeature("managed-policy") || _license.HasFeature("mdm-policy"));

    public bool HasComplianceBundles => _license.IsValid &&
        (_license.HasFeature("compliance-bundles") || _license.HasFeature("managed-policy") || _license.HasFeature("mdm-policy") || IsEnterpriseTier);

    private bool IsEnterpriseTier =>
        _license.IsValid && string.Equals(_license.Tier, "enterprise", StringComparison.OrdinalIgnoreCase);

    public const string PricingPageUrl = "https://opendkg.org/locktier/enterprise";

    public string LicenseBadgeText => _license.IsValid
        ? $"{TierText.ToUpperInvariant()} ACTIVE"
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
                return "60 cloud checks/hr · Unlimited Local CPU";
            }

            return string.Equals(_license.Tier, "pro", StringComparison.OrdinalIgnoreCase)
                ? "1,000 cloud checks/hr · Unlimited Local CPU"
                : "5,000 cloud checks/hr · Unlimited Local CPU";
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

            var tierLabel = _license.Tier.ToLowerInvariant() switch
            {
                "pro" => "PRO",
                "team" or "web3-shield" => "TEAM",
                "ai-devsecops" => "DEVSECOPS",
                _ => "ENTERPRISE",
            };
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
        : "LockTier Free Edition (all 13 local layers unlimited · 60 cloud checks/hr). Click to activate a Pro, Team, or Enterprise key or compare plans.";

    public string OrganizationText => _license.IsValid ? _license.Organization : "No Pro / Team / Enterprise key activated";

    public string TierText => !_license.IsValid
        ? "Free"
        : _license.Tier.ToLowerInvariant() switch
        {
            "pro" => "Pro",
            "team" => "Team",
            "ai-devsecops" => "AI DevSecOps",
            "web3-shield" => "Web3 & Team",
            "enterprise" => "Enterprise",
            _ => CultureInfo.InvariantCulture.TextInfo.ToTitleCase(_license.Tier),
        };

    public string SeatsText => _license.IsValid ? _license.Seats.ToString(CultureInfo.InvariantCulture) : "1 (Personal)";
    public string ExpiresText => _license.IsValid && _license.ExpiresUtc > DateTimeOffset.MinValue
        ? _license.ExpiresUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
        : "—";
    public string LicenseIdText => !string.IsNullOrWhiteSpace(_license.LicenseId) ? _license.LicenseId : "—";
    public string FeaturesSummaryText => _license.IsValid && _license.Features.Count > 0
        ? string.Join(" · ", _license.Features)
        : "Core 13-layer host, device, wallet, x402 & AI agent protection (unlimited local CPU)";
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
    public string PolicyZeroPopupText => _managedPolicy.IsEnforced && _managedPolicy.SuppressUserPrompts ? "MANAGED BY IT (ZERO-POPUP)" : "Normal notifications";
    public string PolicyForceDlpText => _managedPolicy.IsEnforced switch
    {
        true when _managedPolicy.ForceOutboundPiiDlp && _managedPolicy.ForceInboundPiiDlp => "MANAGED BY IT (2-WAY LOCKED)",
        true when _managedPolicy.ForceOutboundPiiDlp => "MANAGED BY IT (OUTBOUND LOCKED)",
        true when _managedPolicy.ForceInboundPiiDlp => "MANAGED BY IT (INBOUND LOCKED)",
        _ => "User-controlled",
    };
    public string PolicyForceMcpAllowlistText => _managedPolicy.IsEnforced && _managedPolicy.EnforceApprovedMcpOnly ? "MANAGED BY IT (ENFORCED)" : "Advisory";
    public string PolicyCircuitBreakerText => _managedPolicy.IsEnforced && _managedPolicy.EnforceCircuitBreaker
        ? $"MANAGED BY IT ({_managedPolicy.CircuitBreakerMaxDenials} denials)"
        : $"{CircuitBreakerMaxDenials} denials (local)";

    public string SilentInstallCommandText =>
        "LockTier-Setup.exe /silent --accept-risk --no-launch --enterprise --license-file \"C:\\deploy\\license.key\" --policy-file \"C:\\deploy\\managed-policy.json\"";

    public string OrgScannerCommandText =>
        "locktier scan-org C:\\repos --json";

    public string FleetSiemLockBannerText => HasFleetOrSiemAccess
        ? "Stream secret-free OCSF v1.1 & CEF security events to Splunk, Microsoft Sentinel, Elastic, or your self-hosted LockTier Fleet Console (strictly HTTPS or loopback)."
        : _license.IsValid
            ? $"Your active {TierText} license unlocks 2-Way PII DLP & {EdgeJudgeQuotaText}. Upgrade to Team ($15/seat/mo) or Enterprise to unlock SIEM Webhook & Self-Hosted Fleet Console."
            : "Activate a Team ($15/seat/mo) or Enterprise key to stream secret-free OCSF v1.1 / CEF events to your SIEM and report endpoint posture to LockTier Fleet Console.";

    partial void OnFeedbackTextChanged(string value) => OnPropertyChanged(nameof(HasFeedback));

    partial void OnLicenseStateReloaded();

    [RelayCommand]
    private void OpenDeploymentKit() => _openDeploymentKit?.Invoke();

    [RelayCommand]
    private async Task OpenPricingPageAsync()
    {
        try
        {
            if (_ui is not null)
            {
                await _ui.OpenExternalAsync(PricingPageUrl, CancellationToken.None).ConfigureAwait(true);
                return;
            }

            OpenUrlCrossPlatform(PricingPageUrl);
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
            SetFeedback("Paste a valid islic1.<payload>.<signature> license key first.", isError: true);
            return;
        }

        var verified = LockTierLicenseVerifier.Verify(raw);
        if (!verified.IsValid)
        {
            SetFeedback($"License verification failed: {verified.StatusMessage}", isError: true);
            return;
        }

        string? tmpPath = null;
        try
        {
            var path = GetUserLicensePath();
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                if (StorageSafety.IsReparsePointInPath(dir))
                {
                    SetFeedback("Refused to write license.key into a symlinked directory.", isError: true);
                    return;
                }

                Directory.CreateDirectory(dir);
            }

            if (StorageSafety.IsReparsePointInPath(path))
            {
                SetFeedback("Refused to overwrite symlinked license.key path.", isError: true);
                return;
            }

            tmpPath = $"{path}.{Guid.NewGuid():N}.tmp";
            File.WriteAllText(tmpPath, raw, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            if (StorageSafety.IsReparsePointInPath(path))
            {
                SetFeedback("Refused to overwrite symlinked license.key path.", isError: true);
                return;
            }

            File.Move(tmpPath, path, overwrite: true);
            tmpPath = null;
            LicenseKeyInput = string.Empty;
            // Commercial privacy default: disable outbound community threat sharing automatically
            // when a valid commercial key is activated (admins can still toggle it manually on ThreatShield).
            _ = ThreatSharingConsent.TrySetCommunitySharing(false);
            ReloadLicenseState();

            var machineOverride = !string.IsNullOrWhiteSpace(verified.LicenseId) &&
                                  !string.Equals(_license.LicenseId, verified.LicenseId, StringComparison.Ordinal);
            var overrideNote = machineOverride
                ? $" Note: a machine-wide MDM/GPO key at {MachineLicensePathText} takes precedence over this per-user key."
                : string.Empty;
            SetFeedback($"{TierText} license activated offline for {verified.Organization} ({verified.Seats} seat{(verified.Seats == 1 ? string.Empty : "s")}, valid until {verified.ExpiresUtc:yyyy-MM-dd}). Community threat sharing set to OFF by default for commercial privacy.{overrideNote}", isError: false);
        }
        catch (Exception ex)
        {
            SetFeedback($"Could not save license key: {ex.Message}", isError: true);
        }
        finally
        {
            if (tmpPath is not null)
            {
                try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { }
            }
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
                SetFeedback($"Removed per-user key; a machine-wide MDM/environment {TierText} license remains active.", isError: false);
            }
            else
            {
                SetFeedback("License removed. Returned to LockTier Free (GPL-3.0) mode.", isError: false);
            }
        }
        catch (Exception ex)
        {
            SetFeedback($"Could not remove license key: {ex.Message}", isError: true);
        }
    }

    [RelayCommand]
    private Task SendFleetHeartbeatAsync() => SendFleetHeartbeatCoreAsync(isBackground: false);

    private async Task SendFleetHeartbeatCoreAsync(bool isBackground)
    {
        if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
        {
            if (!isBackground)
            {
                SetFeedback("Strict Offline Mode is active — Fleet heartbeat was not sent.", isError: true);
            }
            return;
        }

        if (!HasFleetAccess)
        {
            if (!isBackground)
            {
                SetFeedback("Fleet Console telemetry requires a Team or Enterprise license key.", isError: true);
            }
            return;
        }

        var rawUrl = string.IsNullOrWhiteSpace(FleetConsoleUrl) ? "http://127.0.0.1:8443/" : FleetConsoleUrl.Trim();
        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var baseUri) ||
            !(baseUri.Scheme == Uri.UriSchemeHttps || (baseUri.Scheme == Uri.UriSchemeHttp && baseUri.IsLoopback)))
        {
            if (!isBackground)
            {
                SetFeedback("Fleet Console URL must be HTTPS or loopback HTTP.", isError: true);
            }
            return;
        }

        var token = ResolveEffectiveFleetToken();
        if (token.Length < 16)
        {
            if (!isBackground)
            {
                SetFeedback("Enter your Fleet Bearer Token (>= 16 chars) to authenticate the heartbeat.", isError: true);
            }
            return;
        }

        try
        {
            var endpoint = new Uri(baseUri, "/api/v1/heartbeat");
            var posture = _getLivePosture?.Invoke() ?? (FirewallOn: false, PrivacyOn: false, ThreatBlockOn: false, Blocks24h: 0);
            var appVersion = typeof(EnterprisePageViewModel).Assembly.GetName().Version?.ToString(3) ?? "1.3.1";
            var neuralOn = new NeuralGuardSettingsStore().Load().Enabled || _managedPolicy.ForceNeuralGuardOn;
            var userHash = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Environment.UserName ?? string.Empty)))[..8];
            var payload = new
            {
                nodeId = $"{Environment.MachineName.ToLowerInvariant()}-{userHash}",
                hostname = Environment.MachineName,
                os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
                version = appVersion,
                tier = _license.Tier,
                seats = _license.Seats,
                organization = _license.Organization,
                firewallOn = posture.FirewallOn,
                privacyOn = posture.PrivacyOn,
                threatBlockOn = posture.ThreatBlockOn,
                neuralOn,
                dlpOn = EnforceOutboundDlp || EnforceInboundDlp,
                blocks24h = Math.Max(0, posture.Blocks24h),
            };

            using var req = new HttpRequestMessage(HttpMethod.Post, endpoint);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            req.Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
            using var resp = await FleetHttp.SendAsync(req);
            if (!isBackground)
            {
                if (resp.IsSuccessStatusCode)
                {
                    SetFeedback($"Fleet heartbeat accepted (HTTP {(int)resp.StatusCode}) by {endpoint}. Open Fleet Console to view this workstation live.", isError: false);
                }
                else
                {
                    SetFeedback($"Fleet heartbeat rejected (HTTP {(int)resp.StatusCode}). Check your Fleet Bearer Token.", isError: true);
                }
            }
        }
        catch (Exception ex)
        {
            if (!isBackground)
            {
                SetFeedback($"Could not reach Fleet Console at {rawUrl}: {ex.Message}", isError: true);
            }
        }
    }

    [RelayCommand]
    private async Task TestSiemWebhookAsync()
    {
        if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
        {
            SetFeedback("Strict Offline Mode is active — SIEM test event was not sent.", isError: true);
            return;
        }

        if (!HasSiemExport)
        {
            SetFeedback("SIEM Webhook streaming requires a Team or Enterprise license key.", isError: true);
            return;
        }

        var rawUrl = (SiemWebhookUrl ?? string.Empty).Trim();
        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var siemUri) ||
            !EnterpriseAdminConfigStore.IsSafeSiemWebhookUri(siemUri))
        {
            SetFeedback("Enter a valid HTTPS (or loopback HTTP) SIEM Webhook URL (cloud metadata/link-local addresses are blocked).", isError: true);
            return;
        }

        try
        {
            var appVersion = typeof(EnterprisePageViewModel).Assembly.GetName().Version?.ToString(3) ?? "1.3.1";
            var now = DateTimeOffset.UtcNow;
            var testEvent = new
            {
                class_uid = 2004,
                class_name = "Detection Finding",
                activity_id = 1,
                activity_name = "Connectivity Test",
                severity_id = 1,
                severity = "Informational",
                time = now.ToUnixTimeMilliseconds(),
                time_dt = now.ToString("O", CultureInfo.InvariantCulture),
                message = $"LockTier {appVersion} SIEM webhook connectivity verification (secret-free OCSF v1.1 test probe).",
                metadata = new
                {
                    version = "1.1.0",
                    product = new { name = "LockTier", vendor_name = "OpenDKG / M3VC FZE", version = appVersion },
                },
                device = new { hostname = Environment.MachineName },
            };

            using var req = new HttpRequestMessage(HttpMethod.Post, siemUri);
            req.Headers.UserAgent.ParseAdd($"LockTier/{appVersion}");
            req.Content = new StringContent(JsonSerializer.Serialize(testEvent), Encoding.UTF8, "application/json");
            using var resp = await FleetHttp.SendAsync(req);
            if (resp.IsSuccessStatusCode)
            {
                SetFeedback($"SIEM test probe delivered (HTTP {(int)resp.StatusCode}) to {siemUri.Host}.", isError: false);
            }
            else
            {
                SetFeedback($"SIEM endpoint responded with HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase}). Check URL or ingestion auth.", isError: true);
            }
        }
        catch (Exception ex)
        {
            SetFeedback($"Could not reach SIEM Webhook at {rawUrl}: {ex.Message}", isError: true);
        }
    }

    [RelayCommand]
    private async Task OpenFleetConsoleAsync()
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

        if (uri.IsLoopback && !await IsTcpPortReachableAsync(uri.Host, uri.Port).ConfigureAwait(true))
        {
            SetFeedback($"No local LockTier Fleet Console is running on {uri.Host}:{uri.Port}. Start locktier-fleet first (see Deployment Kit -> Fleet Server / Docker) or enter your team's HTTPS Fleet URL.", isError: true);
            return;
        }

        try
        {
            if (_ui is not null)
            {
                await _ui.OpenExternalAsync(uri.AbsoluteUri, CancellationToken.None).ConfigureAwait(true);
            }
            else
            {
                OpenUrlCrossPlatform(uri.AbsoluteUri);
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
        if (!HasFleetOrSiemAccess)
        {
            SetFeedback("SIEM Webhook & Fleet Console settings require a Team or Enterprise license key.", isError: true);
            return;
        }

        if (!string.IsNullOrWhiteSpace(SiemWebhookUrl) &&
            (!Uri.TryCreate(SiemWebhookUrl.Trim(), UriKind.Absolute, out var siemUri) ||
             !EnterpriseAdminConfigStore.IsSafeSiemWebhookUri(siemUri)))
        {
            SetFeedback("SIEM Webhook URL must be HTTPS (or loopback HTTP for local testing) and cannot target cloud metadata/link-local addresses.", isError: true);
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

        var existing = EnterpriseAdminConfigStore.Load();
        string? protectedToken;
        var tokenProtectFailed = false;
        if (string.IsNullOrWhiteSpace(FleetBearerToken))
        {
            protectedToken = null;
        }
        else
        {
            protectedToken = EnterpriseAdminConfigStore.TryProtectToken(FleetBearerToken, _apiKeyProtector);
            if (protectedToken is null)
            {
                tokenProtectFailed = true;
                protectedToken = existing.ProtectedFleetToken;
            }
        }

        var payload = new EnterpriseAdminConfig(
            SiemWebhookUrl: SiemWebhookUrl.Trim(),
            FleetConsoleUrl: FleetConsoleUrl.Trim(),
            EnforceOutboundDlp: EnforceOutboundDlp,
            EnforceInboundDlp: EnforceInboundDlp,
            EnforceSemanticShield: EnforceSemanticShield,
            CircuitBreakerMaxDenials: clampedDenials,
            ProtectedFleetToken: protectedToken);

        var (saved, pathOrError) = EnterpriseAdminConfigStore.Save(payload);
        if (saved)
        {
            var tokenNote = tokenProtectFailed
                ? " Warning: OS keystore encryption was unavailable so the entered Fleet Bearer Token was not persisted."
                : !string.IsNullOrWhiteSpace(FleetBearerToken) && protectedToken is not null
                    ? " Fleet Bearer Token encrypted via OS keystore."
                    : string.Empty;
            SetFeedback($"Fleet & SIEM configuration saved to {pathOrError}.{tokenNote}", isError: tokenProtectFailed);
        }
        else
        {
            SetFeedback($"Failed to save Enterprise Admin settings: {pathOrError}", isError: true);
        }
    }

    /// <summary>
    /// Persists only DLP, Semantic Shield, and Circuit Breaker settings without re-validating
    /// unrelated SIEM or Fleet Console URLs (used by Policies &amp; Compliance Tab 2).
    /// </summary>
    internal (bool Saved, string Message) SaveDlpOnlySettings()
    {
        if (!HasPiiDlp)
        {
            return (false, "2-Way PII DLP requires an active Pro, Team, or Enterprise license key.");
        }

        var clampedDenials = Math.Clamp(CircuitBreakerMaxDenials, 1, 100);
        CircuitBreakerMaxDenials = clampedDenials;

        var existing = EnterpriseAdminConfigStore.Load();
        var updated = existing with
        {
            EnforceOutboundDlp = EnforceOutboundDlp,
            EnforceInboundDlp = EnforceInboundDlp,
            EnforceSemanticShield = EnforceSemanticShield,
            CircuitBreakerMaxDenials = clampedDenials,
        };

        var (saved, pathOrError) = EnterpriseAdminConfigStore.Save(updated);
        return saved
            ? (true, $"Saved 2-Way PII DLP & Circuit Breaker policy to {pathOrError}.")
            : (false, $"Failed to save DLP policy: {pathOrError}");
    }

    [RelayCommand]
    private async Task ExportComplianceEvidenceAsync()
    {
        if (!HasComplianceBundles)
        {
            SetFeedback("Signed Compliance Evidence Bundles require an active Enterprise license.", isError: true);
            return;
        }

        var posture = _getLivePosture?.Invoke() ?? (FirewallOn: false, PrivacyOn: false, ThreatBlockOn: false, Blocks24h: 0);
        var license = _license;
        var managedPolicy = _managedPolicy;
        var outboundDlp = EnforceOutboundDlp;
        var inboundDlp = EnforceInboundDlp;
        var semanticShield = EnforceSemanticShield;
        var maxDenials = CircuitBreakerMaxDenials;

        SetFeedback("Generating signed Compliance Evidence Bundle…", isError: false);
        var result = await Task.Run(() =>
        {
            var osPosture = OsHardeningAuditor.RunAuditWithScore();
            var activePacks = EnterpriseDlpPacks.LoadSelectedPackIds();
            var allowlist = ApprovedMcpAllowlistStore.Load();
            var assets = ApprovedMcpAllowlistStore.DiscoverLocalMcpAssets(allowlist);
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
                McpAllowlist: allowlist,
                DiscoveredMcpAssets: assets,
                OsPosture: osPosture,
                VaultSecretCount: 0,
                NeuralGuardOn: neuralGuardOn);

            return ComplianceEvidencePackBuilder.ExportZipBundle(input);
        }).ConfigureAwait(true);

        SetFeedback(result.Message, isError: !result.Succeeded);
    }

    private void OnFleetHeartbeatTimerTick(object? sender, EventArgs e)
    {
        if (_disposed || !HasFleetAccess)
        {
            return;
        }

        if (ResolveEffectiveFleetToken().Length < 16 || string.IsNullOrWhiteSpace(FleetConsoleUrl))
        {
            return;
        }

        _ = SendFleetHeartbeatCoreAsync(isBackground: true);
    }

    private string ResolveEffectiveFleetToken()
    {
        // Prefer MDM-deployed FleetToken first so central MDM token rotations take effect immediately
        // instead of being shadowed by an older locally persisted token in enterprise-admin.json.
        if (_managedPolicy.IsEnforced && !string.IsNullOrWhiteSpace(_managedPolicy.FleetToken))
        {
            return _managedPolicy.FleetToken.Trim();
        }

        var local = (FleetBearerToken ?? string.Empty).Trim();
        return local.Length >= 16 ? local : string.Empty;
    }

    private void ReloadLicenseState()
    {
        LockTierLicenseVerifier.InvalidateCache();
        EnterpriseManagedPolicy.InvalidateCache();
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
            if (_managedPolicy.EnforceCircuitBreaker) CircuitBreakerMaxDenials = _managedPolicy.CircuitBreakerMaxDenials;
        }

        OnPropertyChanged(nameof(CurrentLicense));
        OnPropertyChanged(nameof(CurrentManagedPolicy));
        OnPropertyChanged(nameof(IsEnterpriseUnlocked));
        OnPropertyChanged(nameof(IsCommunityMode));
        OnPropertyChanged(nameof(HasPiiDlp));
        OnPropertyChanged(nameof(HasCustomDlpRules));
        OnPropertyChanged(nameof(HasSiemExport));
        OnPropertyChanged(nameof(HasFleetAccess));
        OnPropertyChanged(nameof(HasFleetOrSiemAccess));
        OnPropertyChanged(nameof(HasManagedPolicy));
        OnPropertyChanged(nameof(HasComplianceBundles));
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
        OnPropertyChanged(nameof(PolicyZeroPopupText));
        OnPropertyChanged(nameof(PolicyForceDlpText));
        OnPropertyChanged(nameof(PolicyForceMcpAllowlistText));
        OnPropertyChanged(nameof(PolicyCircuitBreakerText));
        OnPropertyChanged(nameof(FleetSiemLockBannerText));
        OnLicenseStateReloaded();
    }

    private void LoadAdminConfig()
    {
        var cfg = EnterpriseAdminConfigStore.Load();
        SiemWebhookUrl = cfg.SiemWebhookUrl;
        FleetConsoleUrl = cfg.FleetConsoleUrl;
        EnforceOutboundDlp = cfg.EnforceOutboundDlp;
        EnforceInboundDlp = cfg.EnforceInboundDlp;
        EnforceSemanticShield = cfg.EnforceSemanticShield;
        CircuitBreakerMaxDenials = Math.Clamp(cfg.CircuitBreakerMaxDenials, 1, 100);
        if (!string.IsNullOrWhiteSpace(cfg.ProtectedFleetToken))
        {
            var decrypted = EnterpriseAdminConfigStore.TryUnprotectToken(cfg.ProtectedFleetToken, _apiKeyProtector);
            if (!string.IsNullOrWhiteSpace(decrypted))
            {
                FleetBearerToken = decrypted;
            }
        }
    }

    private void SetFeedback(string message, bool isError)
    {
        IsFeedbackError = isError;
        FeedbackText = message;
    }

    private static async Task<bool> IsTcpPortReachableAsync(string host, int port)
    {
        try
        {
            using var tcp = new TcpClient();
            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(400));
            await tcp.ConnectAsync(host, port, cts.Token).ConfigureAwait(false);
            return tcp.Connected;
        }
        catch
        {
            return false;
        }
    }

    private static void OpenUrlCrossPlatform(string url)
    {
        if (OperatingSystem.IsWindows())
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url) { UseShellExecute = true });
        }
        else if (OperatingSystem.IsMacOS())
        {
            System.Diagnostics.Process.Start("open", url);
        }
        else
        {
            System.Diagnostics.Process.Start("xdg-open", url);
        }
    }

    private static string GetUserLicensePath() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "LockTier", "license.key");

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        if (_fleetHeartbeatTimer is not null)
        {
            _fleetHeartbeatTimer.StopTimer();
            _fleetHeartbeatTimer.Tick -= OnFleetHeartbeatTimerTick;
        }
    }
}
