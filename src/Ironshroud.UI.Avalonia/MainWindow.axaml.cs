// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using Avalonia;
using Avalonia.Animation;
using Avalonia.Animation.Easings;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Platform;
using Avalonia.Styling;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Ironshroud.Presentation;

namespace Ironshroud.UI.Avalonia;

public partial class MainWindow : Window
{
    private const string WindowBrushKey = "Ironshroud.Window";
    private const double SidebarExpandedWidth = 244;
    private const double MiniWindowMinWidth = 760;
    private const double MiniWindowMinHeight = 430;
    private const double MiniWindowDefaultWidth = 820;
    private const double MiniWindowDefaultHeight = 640;
    private const double FullWindowMinWidth = 900;
    private const double FullWindowMinHeight = 600;

    private IVisualEffectsService? _effects;
    private ShellViewModel? _shell;
    private WindowIcon? _activeWindowIcon;
    private WindowIcon? _inactiveWindowIcon;
    private bool _applyingBackdrop;
    private bool _isMiniWindowLayout;
    private string? _autoShownUpdateVersion;
    private Size _expandedWindowSize = new(1460, 900);

    public MainWindow()
    {
        InitializeComponent();
        if (!OperatingSystem.IsWindows())
        {
            UseNativeCaption();
        }

        UpdateCaptionGlyph();
        Controls.ScrollWheelChaining.Attach(this);
        AddHandler(PointerPressedEvent, OnWindowPointerPressed, RoutingStrategies.Tunnel, handledEventsToo: true);
    }

    /// <summary>
    /// The XAML size is the preferred desktop size. On a smaller display the window must still open
    /// fully inside the screen working area at the active DPI scale, not at negative coordinates.
    /// </summary>
    private void FitToWorkingArea()
    {
        try
        {
            // The platform screen list exists only once the window is opened (X11/Windows).
            var screen = Screens.ScreenFromWindow(this) ?? Screens.Primary;
            if (screen is null)
            {
                return;
            }

            var (width, height, position) = FitToWorkingArea(
                Width, Height, MinWidth, MinHeight, screen.WorkingArea, screen.Scaling);
            // A work area smaller than the 900x600 minimum cannot honour that minimum; lower the
            // floor only as far as the screen requires so the window still opens fully visible.
            MinWidth = Math.Min(MinWidth, width);
            MinHeight = Math.Min(MinHeight, height);
            Width = width;
            Height = height;
            WindowStartupLocation = WindowStartupLocation.Manual;
            Position = position;
        }
        catch (InvalidOperationException)
        {
            // No platform screen yet (headless/early startup); keep the centered XAML default.
        }
    }

    internal static (double Width, double Height, PixelPoint Position) FitToWorkingArea(
        double width,
        double height,
        double minWidth,
        double minHeight,
        PixelRect workingArea,
        double scaling)
    {
        if (!double.IsFinite(scaling) || scaling <= 0)
        {
            scaling = 1;
        }

        var availableWidth = workingArea.Width / scaling;
        var availableHeight = workingArea.Height / scaling;
        var fittedWidth = Math.Max(
            Math.Min(width, availableWidth),
            Math.Min(minWidth, availableWidth));
        var fittedHeight = Math.Max(
            Math.Min(height, availableHeight),
            Math.Min(minHeight, availableHeight));
        // Ceiling can overshoot by one pixel at fractional scales (1280/1.5 -> 1280.0000000000002).
        // Cap in pixels first, then report the DIP size that maps back to that pixel count.
        var pixelWidth = Math.Min((int)Math.Ceiling(fittedWidth * scaling), workingArea.Width);
        var pixelHeight = Math.Min((int)Math.Ceiling(fittedHeight * scaling), workingArea.Height);
        fittedWidth = pixelWidth / scaling;
        fittedHeight = pixelHeight / scaling;

        return (
            fittedWidth,
            fittedHeight,
            new PixelPoint(
                workingArea.X + Math.Max(0, (workingArea.Width - pixelWidth) / 2),
                workingArea.Y + Math.Max(0, (workingArea.Height - pixelHeight) / 2)));
    }

    protected override void OnOpened(EventArgs e)
    {
        base.OnOpened(e);
        FitToWorkingArea();

        if (DataContext is ShellViewModel shell)
        {
            _shell = shell;
            _shell.PropertyChanged += OnShellPropertyChanged;
            _shell.Settings.UiScaleChanged += OnUiScaleChanged;
            _effects = shell.VisualEffects;
            _effects.Changed += OnVisualEffectsChanged;
            ApplyUiScale(_shell.Settings.UiScaleFactor);
            ApplyWindowLayoutForMode(shell.IsMiniMode);
            UpdateWindowDefenseIcon(shell.DefenseVisualState);
        }

        if (Application.Current is { } application)
        {
            application.ActualThemeVariantChanged += OnThemeVariantChanged;
            FontPresetStore.Changed += OnFontPresetChanged;
        }

        ApplyThemeTypography();
        ApplyBackdrop();
        SyncUpdatePopupAutoDisplay();
    }

    protected override void OnClosed(EventArgs e)
    {
        if (_shell is not null)
        {
            _shell.PropertyChanged -= OnShellPropertyChanged;
            _shell.Settings.UiScaleChanged -= OnUiScaleChanged;
            _shell = null;
        }

        _pageAnimCts?.Cancel();
        _pageAnimCts?.Dispose();
        _pageAnimCts = null;

        if (_effects is not null)
        {
            _effects.Changed -= OnVisualEffectsChanged;
            _effects = null;
        }

        if (Application.Current is { } application)
        {
            application.ActualThemeVariantChanged -= OnThemeVariantChanged;
            FontPresetStore.Changed -= OnFontPresetChanged;
        }

        base.OnClosed(e);
    }

    private void OnShellPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_shell is null)
        {
            return;
        }

        if (e.PropertyName is null or nameof(ShellViewModel.IsAllDefensesActive) or nameof(ShellViewModel.DefenseVisualState))
        {
            UpdateWindowDefenseIcon(_shell.DefenseVisualState);
        }

        if (e.PropertyName is null or nameof(ShellViewModel.IsMiniMode))
        {
            ApplyWindowLayoutForMode(_shell.IsMiniMode);
        }

        if (e.PropertyName is null or nameof(ShellViewModel.UpdateAvailable) or nameof(ShellViewModel.LatestVersion))
        {
            SyncUpdatePopupAutoDisplay();
        }

        if (e.PropertyName == nameof(ShellViewModel.SelectedPage))
        {
            RunPageEnterAnimation();
        }
    }

    private void OnUiScaleChanged(object? sender, double factor) => ApplyUiScale(factor);

    private void ApplyUiScale(double factor)
    {
        if (ScaleHost is null)
        {
            return;
        }

        ScaleHost.LayoutTransform = Math.Abs(factor - 1.0) < 0.005
            ? null
            : new ScaleTransform(factor, factor);
    }

    private CancellationTokenSource? _pageAnimCts;

    /// <summary>
    /// Plays a lightweight, cancellable opacity-only fade on page change with zero vertical
    /// transform movement so switching dashboard tabs never bounces or jitters the right pane.
    /// </summary>
    private void RunPageEnterAnimation()
    {
        if (PageHost is null || !IsVisible)
        {
            return;
        }

        _pageAnimCts?.Cancel();
        _pageAnimCts?.Dispose();
        _pageAnimCts = null;

        var mode = _effects?.Current ?? VisualEffects.Auto;
        if (mode == VisualEffects.Off)
        {
            PageHost.Opacity = 1;
            return;
        }

        var cts = new CancellationTokenSource();
        _pageAnimCts = cts;
        var animation = new Animation
        {
            Duration = TimeSpan.FromMilliseconds(90),
            Easing = new CubicEaseOut(),
            FillMode = FillMode.None,
            Children =
            {
                new KeyFrame
                {
                    Cue = new Cue(0d),
                    Setters =
                    {
                        new Setter(OpacityProperty, 0.92),
                    },
                },
                new KeyFrame
                {
                    Cue = new Cue(1d),
                    Setters =
                    {
                        new Setter(OpacityProperty, 1d),
                    },
                },
            },
        };

        _ = animation.RunAsync(PageHost, cts.Token);
    }

    private void SyncUpdatePopupAutoDisplay()
    {
        if (_shell is null)
        {
            return;
        }

        if (!_shell.UpdateAvailable)
        {
            UpdatePopup.IsOpen = false;
            return;
        }

        if (!IsVisible || WindowState == WindowState.Minimized || string.IsNullOrWhiteSpace(_shell.LatestVersion))
        {
            return;
        }

        if (string.Equals(_autoShownUpdateVersion, _shell.LatestVersion, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        _autoShownUpdateVersion = _shell.LatestVersion;
        Dispatcher.UIThread.Post(() =>
        {
            if (_shell is { UpdateAvailable: true } &&
                IsVisible &&
                WindowState != WindowState.Minimized &&
                !AlertsPopup.IsOpen)
            {
                UpdatePopup.IsOpen = true;
            }
        }, DispatcherPriority.Loaded);
    }

    private void ApplyWindowLayoutForMode(bool mini)
    {
        if (RootLayout?.ColumnDefinitions.Count >= 2)
        {
            RootLayout.ColumnDefinitions[0].Width = mini
                ? new GridLength(0)
                : new GridLength(SidebarExpandedWidth);
        }

        if (mini == _isMiniWindowLayout)
        {
            return;
        }

        _isMiniWindowLayout = mini;
        if (mini)
        {
            if (WindowState == WindowState.Maximized)
            {
                WindowState = WindowState.Normal;
            }

            if (Width >= FullWindowMinWidth && Height >= FullWindowMinHeight)
            {
                _expandedWindowSize = new Size(Width, Height);
            }

            MinWidth = MiniWindowMinWidth;
            MinHeight = MiniWindowMinHeight;
            Width = MiniWindowDefaultWidth;
            Height = MiniWindowDefaultHeight;
        }
        else
        {
            MinWidth = FullWindowMinWidth;
            MinHeight = FullWindowMinHeight;
            Width = Math.Max(FullWindowMinWidth, _expandedWindowSize.Width);
            Height = Math.Max(FullWindowMinHeight, _expandedWindowSize.Height);
        }

        // The restored or Mini size must still open fully inside the current screen's working area.
        FitToWorkingArea();
    }

    private void OnVisualEffectsChanged(object? sender, EventArgs e) => ApplyBackdrop();

    private static readonly FontFamily SovereignBodyFont = new("avares://Ironshroud.UI.Avalonia/Assets/Fonts#Inter");
    private static readonly FontFamily DefaultBodyFont = new("Segoe UI Variable Text, Segoe UI, Inter, Noto Sans");

    private void OnThemeVariantChanged(object? sender, EventArgs e)
    {
        ApplyThemeTypography();
        ApplyBackdrop();
        ForceSyncWindowAndTrayIcon();
    }

    private void OnFontPresetChanged() => ApplyThemeTypography();

    private void ApplyThemeTypography()
    {
        var isSovereign = ActualThemeVariant.Equals(IronshroudThemeVariants.SovereignPlatinum)
            || ActualThemeVariant.Equals(IronshroudThemeVariants.SovereignLight);
        var preset = FontPresetStore.Load();
        var bodyFont = FontPresetStore.ResolveBodyFont(preset, isSovereign);
        var headingFont = FontPresetStore.ResolveHeadingFont(preset, isSovereign);
        FontFamily = bodyFont;

        if (Application.Current is { } application)
        {
            application.Resources["Ironshroud.Font.Sans"] = bodyFont;
            application.Resources["Ironshroud.Font.Editorial"] = headingFont;
            var isAutoNonSovereign = !isSovereign && string.Equals(preset, FontPresetStore.Auto, StringComparison.Ordinal);
            application.Resources["Ironshroud.Font.Display"] = isAutoNonSovereign
                ? new FontFamily("SF Pro Display, Segoe UI Variable Display, Inter, Cantarell, Ubuntu, Segoe UI")
                : headingFont;
            application.Resources["Ironshroud.Font.Body"] = isAutoNonSovereign
                ? DefaultBodyFont
                : bodyFont;
        }
    }

    /// <summary>
    /// Requests the strongest backdrop the platform supports for the active theme. The window never
    /// assumes success: <see cref="TopLevel.ActualTransparencyLevel"/> decides the reported status.
    /// </summary>
    private void ApplyBackdrop()
    {
        if (_applyingBackdrop)
        {
            return;
        }

        ApplyThemeTypography();
        _applyingBackdrop = true;
        try
        {
            var glass = IsGlassTheme();
            var mode = _effects?.Current ?? VisualEffects.Auto;

            TransparencyLevelHint = !glass || mode == VisualEffects.Off
                ? [WindowTransparencyLevel.None]
                : mode == VisualEffects.Reduced
                    ? [WindowTransparencyLevel.Blur, WindowTransparencyLevel.None]
                    : [WindowTransparencyLevel.AcrylicBlur, WindowTransparencyLevel.Mica,
                       WindowTransparencyLevel.Blur, WindowTransparencyLevel.None];

            UpdateBackdropTint(glass);
            ReportBackdrop(glass);
        }
        finally
        {
            _applyingBackdrop = false;
        }
    }

    /// <summary>
    /// Keeps the glass surface translucent only when a native backdrop is really composited. Without
    /// one, the same theme falls back to an opaque graphite/quartz gradient so the desktop does not
    /// show through unblurred while preserving dimensional lighting.
    /// </summary>
    private void UpdateBackdropTint(bool glass)
    {
        if (!glass || IsNativeBackdrop(ActualTransparencyLevel))
        {
            Resources.Remove(WindowBrushKey);
            return;
        }

        Resources[WindowBrushKey] = IsGlassLight()
            ? new LinearGradientBrush
            {
                StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
                EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
                GradientStops =
                {
                    new GradientStop(Color.Parse("#EDF2F8"), 0),
                    new GradientStop(Color.Parse("#E3E9F2"), 0.55),
                    new GradientStop(Color.Parse("#D6DFE9"), 1)
                }
            }
            : new LinearGradientBrush
            {
                StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
                EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
                GradientStops =
                {
                    new GradientStop(Color.Parse("#06080D"), 0),
                    new GradientStop(Color.Parse("#0B0F17"), 0.55),
                    new GradientStop(Color.Parse("#04060A"), 1)
                }
            };
    }

    private void ReportBackdrop(bool glass)
    {
        if (_effects is null)
        {
            return;
        }

        var level = ActualTransparencyLevel;
        var status = !glass
            ? "classic theme, solid surfaces"
            : IsNativeBackdrop(level)
                ? $"{level} (native backdrop active)"
                : "simulated glass, native backdrop unavailable";

        _effects.ReportBackdrop(status);
    }

    private bool IsGlassTheme() =>
        ActualThemeVariant.Equals(IronshroudThemeVariants.GlassDark)
        || ActualThemeVariant.Equals(IronshroudThemeVariants.GlassLight);

    private bool IsGlassLight() => ActualThemeVariant.Equals(IronshroudThemeVariants.GlassLight);

    private static bool IsNativeBackdrop(WindowTransparencyLevel level) =>
        level == WindowTransparencyLevel.AcrylicBlur
        || level == WindowTransparencyLevel.Mica
        || level == WindowTransparencyLevel.Blur;

    private void OnWindowPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        var properties = e.GetCurrentPoint(this).Properties;
        if (!properties.IsLeftButtonPressed && !properties.IsRightButtonPressed)
        {
            return;
        }

        // Selectable text handles the pointer before the row does. Keep row selection working when
        // the user left-clicks or right-clicks text inside a ListBox item.
        Controls.DataListSelection.SelectContainingListItem(
            e.Source as Visual,
            focusItem: true);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == WindowStateProperty)
        {
            UpdateCaptionGlyph();
            if (change.NewValue is WindowState state && state != WindowState.Minimized)
            {
                SyncUpdatePopupAutoDisplay();
            }
        }
        else if (change.Property == IsVisibleProperty && change.NewValue is true)
        {
            SyncUpdatePopupAutoDisplay();
        }

        if (change.Property == ActualTransparencyLevelProperty && !_applyingBackdrop)
        {
            var glass = IsGlassTheme();
            UpdateBackdropTint(glass);
            ReportBackdrop(glass);
        }
    }

    /// <summary>
    /// The drawn caption buttons use Segoe MDL2 Assets and Windows placement. Elsewhere (macOS)
    /// the native window buttons are kept over the extended title bar, the title content makes
    /// room for them, and the bell uses a vector icon.
    /// </summary>
    private void UseNativeCaption()
    {
        WindowDecorations = WindowDecorations.Full;
        MinimizeButton.IsVisible = false;
        MaximizeButton.IsVisible = false;
        CloseButton.IsVisible = false;
        BellGlyph.IsVisible = false;
        BellIcon.IsVisible = true;
        UpdateGlyph.IsVisible = false;
        UpdateIcon.IsVisible = true;
        if (OperatingSystem.IsMacOS())
        {
            TitleContent.Margin = new Thickness(70, 0, 0, 0);
        }
    }

    private void OnMinimizeClicked(object? sender, RoutedEventArgs e) =>
        WindowState = WindowState.Minimized;

    private void OnUpdateClicked(object? sender, RoutedEventArgs e)
    {
        AlertsPopup.IsOpen = false;
        UpdatePopup.IsOpen = !UpdatePopup.IsOpen;
    }

    private void OnUpdateDismissClicked(object? sender, RoutedEventArgs e) =>
        UpdatePopup.IsOpen = false;

    private void OnAlertsClicked(object? sender, RoutedEventArgs e)
    {
        UpdatePopup.IsOpen = false;
        AlertsPopup.IsOpen = !AlertsPopup.IsOpen;
    }

    private void OnAlertItemClicked(object? sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: AlertRecord alert } && DataContext is ShellViewModel shell)
        {
            shell.OpenAlert(alert);
        }

        AlertsPopup.IsOpen = false;
    }

    private void OnMaximizeClicked(object? sender, RoutedEventArgs e) => ToggleMaximize();

    private void OnCloseClicked(object? sender, RoutedEventArgs e) => Close();

    private void ToggleMaximize() =>
        WindowState = WindowState == WindowState.Maximized
            ? WindowState.Normal
            : WindowState.Maximized;

    private void UpdateCaptionGlyph()
    {
        if (MaximizeButton is null)
        {
            return;
        }

        var maximized = WindowState == WindowState.Maximized;
        if (MaximizeIcon is not null)
        {
            MaximizeIcon.IsVisible = !maximized;
        }

        if (RestoreIcon is not null)
        {
            RestoreIcon.IsVisible = maximized;
        }

        ToolTip.SetTip(
            MaximizeButton,
            maximized ? "Restore" : "Maximize");
    }

    private WindowIcon? _partialWindowIcon;
    private WindowIcon? _lightActiveWindowIcon;
    private WindowIcon? _lightPartialWindowIcon;
    private WindowIcon? _lightInactiveWindowIcon;
    private int? _lastDefenseVisualState;
    private bool? _lastTaskbarLight;

    public void ForceSyncWindowAndTrayIcon()
    {
        _lastDefenseVisualState = null;
        _lastTaskbarLight = null;
        if (DataContext is ShellViewModel shell)
        {
            UpdateWindowDefenseIcon(shell.DefenseVisualState);
        }
    }

    private static bool IsSystemTaskbarLight()
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
                    @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                    writable: false);
                var val = key?.GetValue("SystemUsesLightTheme");
                if (val is int i)
                {
                    return i == 1;
                }
            }

            if (Application.Current is { } app)
            {
                return app.ActualThemeVariant == global::Avalonia.Styling.ThemeVariant.Light;
            }
        }
        catch
        {
            // Fallback to dark taskbar styling
        }

        return false;
    }

    private void UpdateWindowDefenseIcon(int defenseVisualState)
    {
        var isLightTaskbar = IsSystemTaskbarLight();
        if (_lastDefenseVisualState == defenseVisualState && _lastTaskbarLight == isLightTaskbar)
        {
            return;
        }

        _lastDefenseVisualState = defenseVisualState;
        _lastTaskbarLight = isLightTaskbar;
        try
        {
            WindowIcon selectedIcon;
            if (isLightTaskbar)
            {
                _lightActiveWindowIcon ??= new WindowIcon(AssetLoader.Open(
                    new Uri("avares://Ironshroud.UI.Avalonia/Assets/ironshroud-light-active.ico")));
                _lightPartialWindowIcon ??= new WindowIcon(AssetLoader.Open(
                    new Uri("avares://Ironshroud.UI.Avalonia/Assets/ironshroud-light-partial.ico")));
                _lightInactiveWindowIcon ??= new WindowIcon(AssetLoader.Open(
                    new Uri("avares://Ironshroud.UI.Avalonia/Assets/ironshroud-light-inactive.ico")));

                selectedIcon = defenseVisualState switch
                {
                    2 => _lightActiveWindowIcon,
                    1 => _lightPartialWindowIcon,
                    _ => _lightInactiveWindowIcon,
                };
            }
            else
            {
                _activeWindowIcon ??= new WindowIcon(AssetLoader.Open(
                    new Uri("avares://Ironshroud.UI.Avalonia/Assets/ironshroud-active.ico")));
                _partialWindowIcon ??= new WindowIcon(AssetLoader.Open(
                    new Uri("avares://Ironshroud.UI.Avalonia/Assets/ironshroud-partial.ico")));
                _inactiveWindowIcon ??= new WindowIcon(AssetLoader.Open(
                    new Uri("avares://Ironshroud.UI.Avalonia/Assets/ironshroud-inactive.ico")));

                selectedIcon = defenseVisualState switch
                {
                    2 => _activeWindowIcon,
                    1 => _partialWindowIcon,
                    _ => _inactiveWindowIcon,
                };
            }

            // Use native multi-frame .ico (16/20/24/32/48/64/128/256) for both Window and TrayIcon
            // so Windows Shell_NotifyIcon selects the exact DPI-native 16px/20px/24px frame without GDI downscaling.
            Icon = selectedIcon;

            if (Application.Current is { } app && TrayIcon.GetIcons(app) is { Count: > 0 } trayIcons)
            {
                var tooltip = defenseVisualState switch
                {
                    2 => "IronShroud — All Defenses Active",
                    1 => "IronShroud — Partial / Degraded Protection",
                    _ => "IronShroud — All Defenses Off",
                };

                foreach (var item in trayIcons)
                {
                    item.Icon = selectedIcon;
                    item.ToolTipText = tooltip;
                }
            }
        }
#pragma warning disable CA1031 // Headless test hosts may not provide platform window icons.
        catch (Exception)
#pragma warning restore CA1031
        {
        }
    }
}
