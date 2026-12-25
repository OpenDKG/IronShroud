// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>Optional, external-only support for the open-source LockTier project.</summary>
public sealed partial class SupportPageViewModel : PageViewModel
{
    private readonly DonationConfig _config;
    private readonly IUserInteraction _ui;

    public SupportPageViewModel(IUserInteraction ui)
        : base("Community Guide", "Visual walkthrough of LockTier's 13 free protection layers", "S")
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
            "1. Pick your view (Mini, Simple, or Advanced)",
            "Switch anytime from the top bar. Mini is a compact 6-shield live widget; Simple gives everyday one-click protection in plain language; Advanced unlocks full dashboards, Neural AI, AI Agent hooks, Device Shield (Layers 10–12), and Enterprise governance."),
        new(
            "2. Check the top Defense Switch",
            "Green (DEFENSE ACTIVE) means Firewall Shield, Privacy DNS, and LockTier Guard Block mode are all active. Amber (PARTIAL) means one or more layers are paused or in Audit mode. Red (DEFENSE OFF) means active blocking is off."),
        new(
            "3. Approve or block apps once (Network Control)",
            OperatingSystem.IsWindows()
                ? "Complete and Light installs turn Shield on during setup, and firewall rules are written only while LockTier Shield is on. When an app connects to the internet for the first time, LockTier Shield asks Allow or Block and remembers your choice even after app updates."
                : OperatingSystem.IsLinux()
                    ? "Complete and Light installs turn Shield on during setup, and firewall rules are written only while LockTier Shield is on. LockTier Shield enforces outbound rules through the root locktierd daemon with nftables (table inet locktier) and remembers your Allow/Block choices."
                    : "Complete and Light installs turn Shield on during setup, and firewall rules are written only while LockTier Shield is on. LockTier Shield enforces outbound rules through the LockTierFilter network extension and remembers your Allow/Block choices."),
        new(
            "4. Keep ads, trackers & phishing out (Privacy Shield)",
            $"Privacy Shield runs a local encrypted DNS-over-HTTPS resolver ({PlatformText.DnsResolverName}). Complete and Light installs turn it on and point adapter DNS at it automatically. Add custom allowed or blocked domains anytime in Privacy Shield."),
        new(
            "5. Guard your AI coding agents & secrets (Agents + Device Shield)",
            "LockTier protects 11 AI coding harnesses (Claude Code, Cursor, Codex, OpenCode/OpenChamber, Antigravity, Windsurf, Copilot CLI, Gemini CLI, Cline, ZCode, DeepSeek) and local MCP configs. A Complete install, the default in Windows Setup, includes them alongside Layer 13 Native Neural Pre-Execution and lightweight Blackbox & OriginTrail DKG thin-relays (zero heavy local servers required). Store real API keys inside Device Shield → Secret Vault so agents only ever see lt_vault_ placeholders."),
        new(
            "6. Safe Quarantine & 1-Click OS Hardening",
            "Suspicious downloads are safely isolated as .quar (never deleted) in LockTier Guard — click Restore & Trust if you want to keep a tool. Use Device Shield → OS Posture to audit and fix Windows/macOS/Linux hardening checks with 1 click."),
        new(
            "7. Optional integrations & Enterprise",
            "Everything works 100% locally and free across all 13 layers. Optional add-ons: free personal VirusTotal API key (Integrations), opt-in Community Sharing (OFF by default), and offline ECDSA Enterprise licenses (License & Fleet, Policies & Compliance, Deployment Kit)."),
    ];

    public IReadOnlyList<UsageStep> QuickRecipes { get; } =
    [
        new(
            "An app asks for internet access",
            "Click Allow for trusted apps (browsers, games, dev tools) or Block to stop unwanted telemetry. LockTier remembers your decision automatically across app updates."),
        new(
            "A downloaded file was quarantined",
            "Open LockTier Guard Dashboard → Safe Quarantine Vault. Nothing is ever permanently deleted — inspect the reason, then click Restore & Trust (to permanently allow its SHA-256) or Delete."),
        new(
            "Protecting 11 AI coding agents (Claude, Cursor, Codex, OpenCode & more)",
            "Full Install activates Layer 13 Native Neural Pre-Execution and lightweight Blackbox/DKG thin-relays automatically (zero heavy local servers required). Open Agent Dashboard → Test guard to verify blocking immediately, and save API keys in Device Shield → Secret Vault."),
        new(
            "Running 100% air-gapped or Strict Offline",
            "Enable Strict Offline Mode in Settings (or deploy ForceStrictOffline via managed-policy.json). LockTier disables all outbound feeds, relays, and model auto-sync while keeping all local firewall, DLP, Clipboard, Vault, and Neural CPU shields running."),
        new(
            "Checking a suspicious file hash on VirusTotal",
            "Open Integrations → Reputation provider → Configure and paste a free personal API key from virustotal.com. LockTier only ever sends the SHA-256 hash, never your files."),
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
    [NotifyPropertyChangedFor(nameof(IsModesGuideTab))]
    [NotifyPropertyChangedFor(nameof(IsFirewallGuideTab))]
    [NotifyPropertyChangedFor(nameof(IsPrivacyGuideTab))]
    [NotifyPropertyChangedFor(nameof(IsGuardGuideTab))]
    [NotifyPropertyChangedFor(nameof(IsAgentsGuideTab))]
    [NotifyPropertyChangedFor(nameof(IsDeviceGuideTab))]
    [NotifyPropertyChangedFor(nameof(IsNeuralGuideTab))]
    [NotifyPropertyChangedFor(nameof(IsFaqGuideTab))]
    private int _selectedGuideTab;

    public bool IsModesGuideTab => SelectedGuideTab == 0;
    public bool IsFirewallGuideTab => SelectedGuideTab == 1;
    public bool IsPrivacyGuideTab => SelectedGuideTab == 2;
    public bool IsGuardGuideTab => SelectedGuideTab == 3;
    public bool IsAgentsGuideTab => SelectedGuideTab == 4;
    public bool IsDeviceGuideTab => SelectedGuideTab == 5;
    public bool IsNeuralGuideTab => SelectedGuideTab == 6;
    public bool IsFaqGuideTab => SelectedGuideTab == 7;

    [RelayCommand]
    private void SelectModesGuideTab() => SelectedGuideTab = 0;

    [RelayCommand]
    private void SelectFirewallGuideTab() => SelectedGuideTab = 1;

    [RelayCommand]
    private void SelectPrivacyGuideTab() => SelectedGuideTab = 2;

    [RelayCommand]
    private void SelectGuardGuideTab() => SelectedGuideTab = 3;

    [RelayCommand]
    private void SelectAgentsGuideTab() => SelectedGuideTab = 4;

    [RelayCommand]
    private void SelectDeviceGuideTab() => SelectedGuideTab = 5;

    [RelayCommand]
    private void SelectNeuralGuideTab() => SelectedGuideTab = 6;

    [RelayCommand]
    private void SelectFaqGuideTab() => SelectedGuideTab = 7;

    [ObservableProperty]
    private string _actionStatus = "Optional support helps fund ongoing development. LockTier remains free and open-source.";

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
            ActionStatus = "The external support page was requested in your default browser. LockTier never processes payments.";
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
