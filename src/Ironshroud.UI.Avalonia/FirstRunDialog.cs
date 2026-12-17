// SPDX-License-Identifier: GPL-3.0-or-later
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Ironshroud.Contracts.Blackbox;
using Ironshroud.Contracts.Modules;
using Ironshroud.Presentation;

namespace Ironshroud.UI.Avalonia;

/// <summary>
/// First-run component picker. Nothing is downloaded or installed until the operator accepts the
/// terms and presses Apply; Skip changes no component and only records the onboarding decision.
/// </summary>
public sealed class FirstRunDialog : Window
{
    private static IBrush BackgroundBrush => IronshroudDialogTheme.WindowBackground;
    private static IBrush SurfaceBrush => IronshroudDialogTheme.Surface;
    private static IBrush BorderBrushStatic => IronshroudDialogTheme.Border;
    private static IBrush ForegroundBrush => IronshroudDialogTheme.TextPrimary;
    private static IBrush MutedBrush => IronshroudDialogTheme.TextMuted;

    private readonly CheckBox _dkg = new() { Content = "OriginTrail DKG testnet (npm package, local node)", Foreground = ForegroundBrush };
    private readonly CheckBox _blackbox = new() { Content = "Blackbox (Umanitek official installer; large third-party download)", Foreground = ForegroundBrush };
    private readonly CheckBox _community = new() { Content = "Ironshroud starter community feed (bundled, offline)", IsChecked = true, Foreground = ForegroundBrush };
    private readonly CheckBox _automaticSharing = new() { Content = "Enable Blackbox automatic community threat sharing (opt-in; Reporter Terms apply; toggle anytime on Agents)", IsChecked = false, Foreground = ForegroundBrush };
    private readonly CheckBox _accept = new()
    {
        Content = new TextBlock
        {
            Text = "I accept the third-party and Reporter Terms for the optional selections above.",
            Foreground = ForegroundBrush,
            TextWrapping = TextWrapping.Wrap,
        },
    };
    private readonly Button _apply = new()
    {
        Content = "Apply",
        IsEnabled = false,
        Padding = new Thickness(14, 7),
        Classes = { "primary" },
    };
    private readonly IApiKeyProtector _protector;
    private bool _accepted;

    public FirstRunDialog(IApiKeyProtector protector)
    {
        _protector = protector ?? throw new ArgumentNullException(nameof(protector));
        Title = "Set up Ironshroud";
        Width = 720;
        Height = 680;
        MinWidth = 520;
        MinHeight = 420;
        CanResize = true;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        Background = BackgroundBrush;
        Foreground = ForegroundBrush;

        _accept.IsCheckedChanged += (_, _) => _apply.IsEnabled = _accept.IsChecked == true;
        // Automatic sharing only makes sense for a selected (or already installed) Blackbox.
        _automaticSharing.IsEnabled = false;
        _blackbox.IsCheckedChanged += (_, _) =>
        {
            _automaticSharing.IsEnabled = _blackbox.IsChecked == true;
            if (_blackbox.IsChecked != true)
            {
                _automaticSharing.IsChecked = false;
            }
        };
        _apply.Click += (_, _) =>
        {
            _accepted = true;
            Close();
        };
        var skip = new Button
        {
            Content = "Skip for now",
            Padding = new Thickness(14, 7),
            Background = IronshroudDialogTheme.SurfaceAlt,
            Foreground = ForegroundBrush,
            BorderBrush = BorderBrushStatic,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
        };
        skip.Click += (_, _) => Close();

        Content = BuildContent(skip);
    }

    public bool Accepted => _accepted;

    internal CheckBox BlackboxOption => _blackbox;

    internal CheckBox AutomaticSharingOption => _automaticSharing;

    protected override void OnOpened(EventArgs e)
    {
        base.OnOpened(e);
        try
        {
            var screen = Screens.ScreenFromWindow(this) ?? Screens.Primary;
            if (screen is null)
            {
                return;
            }

            var (width, height, _) = MainWindow.FitToWorkingArea(
                Width, Height, MinWidth, MinHeight, screen.WorkingArea, screen.Scaling);
            Width = Math.Max(MinWidth, width);
            Height = Math.Max(MinHeight, height);
        }
        catch (InvalidOperationException)
        {
            // Headless/early startup has no platform screen; keep the centered default.
        }
    }

    public static async Task<bool> ShowAsync(
        Window owner,
        IApiKeyProtector protector,
        ILoopbackListenerInspector? listenerInspector = null)
    {
        var dialog = new FirstRunDialog(protector);
        await dialog.ShowDialog(owner).ConfigureAwait(true);
        if (!dialog.Accepted)
        {
            OnboardingStore.Save(new OnboardingSettings(true, true, false, false));
            return false;
        }

        var settings = new OnboardingSettings(
            Completed: true,
            Skipped: false,
            Dkg: dialog._dkg.IsChecked == true,
            Blackbox: dialog._blackbox.IsChecked == true);
        OnboardingStore.Save(settings);

        if (dialog._community.IsChecked == true)
        {
            try
            {
                new CommunityFeedSettingsStore(protector).Save(new CommunityFeedSettings(
                    Enabled: true,
                    Url: CommunityFeedSettingsStore.StarterFeedUrl,
                    Token: string.Empty));
            }
            catch (NotSupportedException)
            {
                // The starter feed has no token; a host without a protector can still skip it.
            }
        }

        var installer = new OptionalModuleInstaller();
        if (settings.Dkg)
        {
            installer.InstallDkg();
        }

        if (settings.Blackbox)
        {
            installer.InstallBlackbox();
        }

        // Provision sharing only after Blackbox was selected and its installer ran; the dashboard
        // is not contacted for a component the operator did not choose.
        if (settings.Blackbox && dialog._automaticSharing.IsChecked == true)
        {
            BlackboxAutomaticSharingProvisioner.TryMarkPending();
            using var blackboxClient = new BlackboxDashboardClient(listenerInspector: listenerInspector);
            await BlackboxAutomaticSharingProvisioner
                .TryApplyToDashboardAsync(blackboxClient, CancellationToken.None)
                .ConfigureAwait(true);
        }

        return true;
    }

    private ScrollViewer BuildContent(Button skip)
    {
        var panel = new StackPanel { Spacing = 12, Margin = new Thickness(24) };
        panel.Children.Add(new Image
        {
            Source = new Bitmap(AssetLoader.Open(new Uri("avares://Ironshroud.UI.Avalonia/Assets/ironshroud-lockup-active.png"))),
            Width = 220,
            HorizontalAlignment = HorizontalAlignment.Left,
            Margin = new Thickness(0, 0, 0, 4),
        });
        panel.Children.Add(new SelectableTextBlock
        {
            Text = "Set up Ironshroud",
            FontSize = 22,
            FontWeight = FontWeight.SemiBold,
            Foreground = ForegroundBrush,
        });
        panel.Children.Add(new SelectableTextBlock
        {
            Text = "Ironshroud core is already installed. Choose optional components below. Nothing is downloaded or installed until you click Apply and accept the terms.",
            Foreground = MutedBrush,
            FontSize = 12,
            TextWrapping = TextWrapping.Wrap,
        });
        panel.Children.Add(Card(
            "Components (Modify)",
            new SelectableTextBlock { Text = "Local service — history, firewall inventory and secure IPC (built in)", Foreground = MutedBrush, FontSize = 11, TextWrapping = TextWrapping.Wrap },
            new SelectableTextBlock { Text = "Local file scanner — SHA-256 on demand, no upload (built in)", Foreground = MutedBrush, FontSize = 11, TextWrapping = TextWrapping.Wrap },
            _dkg,
            _blackbox,
            _community,
            _automaticSharing));
        panel.Children.Add(Card(
            "Before you apply",
            new SelectableTextBlock
            {
                Text = OperatingSystem.IsWindows()
                    ? "Selected installers run in a visible PowerShell window. They may download hundreds of MB, " +
                      "create a local testnet wallet/config and a scheduled task, and may ask for UAC or third-party terms. " +
                      "Ironshroud does not hide, bundle or vouch for third-party code."
                    : "Selected installers run in a visible terminal window. They may download hundreds of MB " +
                      "and create a local testnet wallet/config, and may ask for package manager or third-party terms. " +
                      "Ironshroud does not hide, bundle or vouch for third-party code.",
                Foreground = MutedBrush,
                FontSize = 11,
                TextWrapping = TextWrapping.Wrap,
            }));
        panel.Children.Add(_accept);
        panel.Children.Add(new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Right,
            Spacing = 8,
            Children = { skip, _apply },
        });

        return new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
    }

    private static Border Card(string title, params Control[] children)
    {
        var panel = new StackPanel { Spacing = 8 };
        panel.Children.Add(new SelectableTextBlock { Text = title, Foreground = ForegroundBrush, FontSize = 13, FontWeight = FontWeight.SemiBold, TextWrapping = TextWrapping.Wrap });
        foreach (var child in children)
        {
            panel.Children.Add(child);
        }

        return new Border
        {
            Background = SurfaceBrush,
            BorderBrush = BorderBrushStatic,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(14),
            Child = panel,
        };
    }
}

