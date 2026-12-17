// SPDX-License-Identifier: GPL-3.0-or-later
using Ironshroud.Contracts;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Ironshroud.Presentation;

namespace Ironshroud.UI.Avalonia;

/// <summary>Optional, external-only support for the open-source Ironshroud project.</summary>
public sealed partial class SupportPageViewModel : PageViewModel
{
    private readonly DonationConfig _config;
    private readonly IUserInteraction _ui;

    public SupportPageViewModel(IUserInteraction ui)
        : base("How to Use", "Step-by-step guide to using IronShroud's protection layers", "S")
    {
        _ui = ui ?? throw new ArgumentNullException(nameof(ui));
        _config = DonationDestinations.Load();

        HasBuyMeACoffee = DonationDestinations.IsValidPage(
            _config.BuyMeACoffeeUrl, DonationPlatform.BuyMeACoffee);
        HasPayPal = DonationDestinations.IsValidPage(_config.PaypalUrl, DonationPlatform.PayPal);
        HasGitHubSponsors = DonationDestinations.IsValidPage(
            _config.GithubSponsorsUrl, DonationPlatform.GitHubSponsors);

        CryptoOptions = (_config.Crypto ?? [])
            .OfType<CryptoDonationConfig>()
            .Where(DonationDestinations.IsValidCrypto)
            .Select(option => new CryptoDonationRow(
                option.Currency.ToUpperInvariant(), option.Network, option.Address))
            .ToList();

        CryptoEmptyText = CryptoOptions.Count == 0
            ? "No verified public receiving addresses are configured in this build."
            : $"Available receiving addresses: {CryptoOptions.Count}. Always match the exact network before sending.";
        SetupNote = "Free and open-source software. If it's useful to you, you can support ongoing development and maintenance.";
    }

    public IReadOnlyList<UsageStep> UsageSteps { get; } =
    [
        new(
            "1. Choose your interface mode (Mini, Simple, or Advanced)",
            "Switch anytime from the top bar. Mini gives a compact 4-card live widget with instant toggles; Simple focuses on core PC protection (Firewall, Privacy DNS, ThreatShield, Anti-Ransomware, Quarantine) with zero DKG or Blackbox setup; Advanced unlocks full telemetry, AI Agent dashboards, and optional integrations."),
        new(
            "2. Cloud ThreatShield, Anti-Ransomware & Live Inspector",
            "Open ThreatShield Dashboard to toggle between Block (On) and Audit (Monitor). IronShroud syncs a compact ~319 KB SHA-256 verified Bloom filter (266,000+ open-license Malware, Ransomware, AI Supply Chain, Phishing, and Spyware indicators) so 99.9% of clean checks stay local (~0.01 ms). Use the search/filter bar in Live Threat Shield Activity and click any item to inspect full details or copy text on the right."),
        new(
            "3. Safe Quarantine Vault & Restore & Trust",
            "Confirmed malicious downloads are isolated into .quar in Block mode (running process stopped, execute bits stripped — never auto-deleted). If you intentionally want to keep a quarantined tool, click Restore & Trust to restore it and permanently allow its exact SHA-256 hash locally. You can click Revoke anytime."),
        new(
            "4. OS-Level Outbound Firewall (Network Control)",
            OperatingSystem.IsWindows()
                ? "IronShroud creates or removes rules through its elevated service only while IronShroud Shield is on. Complete and Light installs turn Shield on during setup; in an Optional install you choose."
                : OperatingSystem.IsLinux()
                    ? "IronShroud Shield enforces rules through the root ironshroudd daemon with nftables (table inet ironshroud); Enable installs the daemon once through polkit."
                    : "IronShroud Shield enforces rules through the IronshroudFilter network extension, approved once in System Settings > General > Login Items & Extensions."),
        new(
            "5. Privacy Dashboard & Encrypted DNS (DoH)",
            PlatformText.DaemonSwitchesDns
                ? $"Privacy Dashboard filters ads, trackers, and malicious domains locally via DNS-over-HTTPS ({PlatformText.DnsResolverName}). Click Graph on any recently blocked domain to check or submit it to ThreatBridge without creating duplicates."
                : $"Privacy Dashboard runs a loopback DNS-over-HTTPS resolver. Complete and Light installs turn it on and point adapter DNS at it; in an Optional install you choose. Click Graph on any recently blocked domain to check it in Cloudflare ThreatBridge and submit deduplicated privacy flags when new."),
        new(
            "6. Offline AI Agent & MCP Guard (plus optional DKG / Blackbox)",
            "IronShroud automatically scans local MCP configs (Claude Desktop, Cursor, Windsurf, VS Code, Antigravity) for hidden Unicode prompt smuggling, tool poisoning, SHA-256 rug-pull tampering, and malicious npx/uvx packages — with no Blackbox or DKG node required. DKG, Blackbox and agent hooks are separate integrations; A Complete install, the default in Windows Setup, includes them, while Light leaves them out."),
        new(
            "7. Status Colors, Persistence & Self-Defense",
            "Status colors follow one rule across IronShroud: Green = healthy / active / Hooked, Amber = Degraded / Audit / pending, Red = Offline / Failed / Blocked. Persistence Watcher, hosts File Tamper Guard, and OS service auto-recovery run silently in the background. Open About IronShroud below for a full breakdown of all 7 protection layers."),
    ];

    public bool HasBuyMeACoffee { get; }

    public bool HasPayPal { get; }

    public bool HasGitHubSponsors { get; }

    public IReadOnlyList<CryptoDonationRow> CryptoOptions { get; }

    public bool HasCrypto => CryptoOptions.Count != 0;

    public string CryptoEmptyText { get; }

    public string SetupNote { get; }

    public string BuyMeACoffeeStatus => HasBuyMeACoffee ? "External creator page" : "Not configured";

    public string PayPalStatus => HasPayPal ? "External PayPal.Me page" : "Not configured";

    public string GitHubSponsorsStatus => HasGitHubSponsors ? "External sponsor page" : "Not configured";

    [ObservableProperty]
    private string _actionStatus = "Optional support helps fund ongoing development. IronShroud remains free and open-source.";

    [RelayCommand]
    private Task OpenSupportWebsiteAsync() => OpenExternalAsync(ProjectLinks.Support);

    [RelayCommand]
    private Task OpenGitHubIssuesAsync() => OpenExternalAsync(ProjectLinks.NewIssue);

    [RelayCommand]
    private Task OpenGitHubRepositoryAsync() => OpenExternalAsync(ProjectLinks.Repository);

    [RelayCommand]
    private async Task OpenDonationPageAsync(string? provider)
    {
        string? target = provider switch
        {
            "coffee" when HasBuyMeACoffee => _config.BuyMeACoffeeUrl,
            "paypal" when HasPayPal => _config.PaypalUrl,
            "github" when HasGitHubSponsors => _config.GithubSponsorsUrl,
            _ => null,
        };

        if (target is null)
        {
            ActionStatus = "This support destination is not configured.";
            return;
        }

        // Validate again at the actual launch boundary, not only when the card is rendered.
        var platform = provider switch
        {
            "coffee" => DonationPlatform.BuyMeACoffee,
            "paypal" => DonationPlatform.PayPal,
            "github" => DonationPlatform.GitHubSponsors,
            _ => (DonationPlatform)(-1),
        };

        if (!DonationDestinations.IsValidPage(target, platform))
        {
            ActionStatus = "This support link did not pass validation.";
            return;
        }

        try
        {
            await _ui.OpenExternalAsync(target, CancellationToken.None).ConfigureAwait(true);
            ActionStatus = "The external support page was requested in your default browser. IronShroud never processes payments.";
        }
        catch (Exception exception) when (exception is
                     System.ComponentModel.Win32Exception or InvalidOperationException or NotSupportedException)
        {
            ActionStatus = "Could not open the external support page.";
        }
    }

    [RelayCommand]
    private async Task CopyCryptoAddressAsync(CryptoDonationRow? option)
    {
        if (option is null ||
            !CryptoOptions.Any(row =>
                string.Equals(row.Currency, option.Currency, StringComparison.Ordinal) &&
                string.Equals(row.Network, option.Network, StringComparison.Ordinal) &&
                string.Equals(row.Address, option.Address, StringComparison.Ordinal)))
        {
            ActionStatus = "No validated wallet address was selected.";
            return;
        }

        try
        {
            await _ui.CopyTextAsync(option.Address, CancellationToken.None).ConfigureAwait(true);
            ActionStatus = $"Copied {option.Currency} public receive address ({option.Network}). Verify the network and recipient before sending.";
        }
        catch (Exception exception) when (exception is
                     System.Runtime.InteropServices.ExternalException or InvalidOperationException or NotSupportedException)
        {
            ActionStatus = "Clipboard is busy. Select and copy the address manually.";
        }
    }

    private async Task OpenExternalAsync(string target)
    {
        try
        {
            await _ui.OpenExternalAsync(target, CancellationToken.None).ConfigureAwait(true);
        }
        catch (Exception exception) when (exception is
                     System.ComponentModel.Win32Exception or InvalidOperationException or NotSupportedException)
        {
            ActionStatus = "Windows could not open the link.";
        }
    }
}

public sealed record UsageStep(string Title, string Detail);

public sealed record CryptoDonationRow(string Currency, string Network, string Address)
{
    public string Heading => $"{Currency} · {Network}";

    public string NetworkWarning => Currency == "USDC"
        ? $"Only send USDC using {Network}. Other networks and token contracts are not interchangeable."
        : $"Use {Network} only. Verify the recipient's public address before transferring.";
}
