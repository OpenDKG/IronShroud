// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using Avalonia;
using Avalonia.Animation;
using Avalonia.Animation.Easings;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Avalonia.Styling;
using Avalonia.Threading;
using Avalonia.VisualTree;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

public partial class MainWindow : Window
{
    private const string WindowBrushKey = "LockTier.Window";
    private const double SidebarExpandedWidth = 244;
    private const double MiniWindowMinWidth = 860;
    private const double MiniWindowMinHeight = 560;
    private const double MiniWindowDefaultWidth = 940;
    private const double MiniWindowDefaultHeight = 760;
    private const double SimpleWindowDefaultWidth = 1280;
    private const double SimpleWindowDefaultHeight = 840;
    private const double FullWindowMinWidth = 960;
    private const double FullWindowMinHeight = 640;

    private IVisualEffectsService? _effects;
    private ShellViewModel? _shell;
    private WindowIcon? _activeWindowIcon;
    private WindowIcon? _inactiveWindowIcon;
    private bool _applyingBackdrop;
    private UiMode? _appliedWindowMode;
    private string? _autoShownUpdateVersion;
    private Size _expandedWindowSize = new(1460, 900);
    private readonly Dictionary<object, Control> _pageViewCache = new(ReferenceEqualityComparer.Instance);
    private Bitmap? _themeBackgroundBitmap;
    private string? _themeBackgroundAssetUri;

    public MainWindow()
    {
        InitializeComponent();
        DataTemplates.Add(new FuncDataTemplate<LockTierNeuralDashboardPageViewModel>(
            (_, _) => new Views.LockTierNeuralDashboardView()));
        if (PageHost is not null)
        {
            PageHost.ContentTemplate = new CachedPageViewTemplate(DataTemplates, _pageViewCache);
        }

        OnWindowInitialized();
        if (!OperatingSystem.IsWindows())
        {
            UseNativeCaption();
        }

        UpdateCaptionGlyph();
        Controls.ScrollWheelChaining.Attach(this);
        SizeChanged += OnWindowSizeChanged;
        AddHandler(PointerPressedEvent, OnWindowPointerPressed, RoutingStrategies.Tunnel, handledEventsToo: true);
    }

    /// <summary>
    /// The XAML size is the preferred desktop size. On a smaller display the window must still open
    /// fully inside the screen working area at the active DPI scale, not at negative coordinates.
    /// </summary>
    partial void OnWindowInitialized();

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
            ApplyWindowLayoutForMode(shell.CurrentUiMode);
            UpdateWindowDefenseIcon(shell.DefenseVisualState);
        }

        if (Application.Current is { } application)
        {
            application.ActualThemeVariantChanged += OnThemeVariantChanged;
            FontPresetStore.Changed += OnFontPresetChanged;
        }

        ApplyThemeTypography();
        ApplyBackdrop();
        UpdateThemeBackground();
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
        _pageViewCache.Clear();

        if (ThemeBackgroundImage is not null)
        {
            ThemeBackgroundImage.Source = null;
        }

        _themeBackgroundBitmap?.Dispose();
        _themeBackgroundBitmap = null;
        _themeBackgroundAssetUri = null;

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

        if (e.PropertyName is null or nameof(ShellViewModel.IsMiniMode) or nameof(ShellViewModel.CurrentUiMode))
        {
            ApplyWindowLayoutForMode(_shell.CurrentUiMode);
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

    private double _activeUiScaleFactor = 1.0;

    private void OnUiScaleChanged(object? sender, double factor) => ApplyUiScale(factor);

    private void OnWindowSizeChanged(object? sender, SizeChangedEventArgs e) => UpdateResponsiveChrome();

    private void ApplyUiScale(double factor)
    {
        _activeUiScaleFactor = factor > 0.1 ? factor : 1.0;
        if (ScaleHost is null)
        {
            return;
        }

        ScaleHost.LayoutTransform = Math.Abs(factor - 1.0) < 0.005
            ? null
            : new ScaleTransform(factor, factor);
        UpdateResponsiveChrome();
    }

    private void UpdateResponsiveChrome()
    {
        var width = Bounds.Width > 0 ? Bounds.Width : Width;
        if (double.IsNaN(width) || width <= 0)
        {
            return;
        }

        var logicalWidth = width / Math.Max(0.5, _activeUiScaleFactor);
        var isMini = _shell?.IsMiniMode == true;

        if (TitleBarSubtitle is not null)
        {
            TitleBarSubtitle.IsVisible = !isMini && logicalWidth >= 1140;
        }

        if (HeaderSelectorsPanel is not null)
        {
            var stackHeaderControls = logicalWidth < 1160;
            if (stackHeaderControls)
            {
                Grid.SetRow(HeaderSelectorsPanel, 1);
                Grid.SetColumn(HeaderSelectorsPanel, 0);
                Grid.SetColumnSpan(HeaderSelectorsPanel, 3);
                HeaderSelectorsPanel.Margin = new Thickness(0, 6, 0, 0);
            }
            else
            {
                Grid.SetRow(HeaderSelectorsPanel, 0);
                Grid.SetColumn(HeaderSelectorsPanel, 2);
                Grid.SetColumnSpan(HeaderSelectorsPanel, 1);
                HeaderSelectorsPanel.Margin = new Thickness(0);
            }
        }

        if (HeaderStatusPill is not null && _shell is not null)
        {
            HeaderStatusPill.IsVisible = _shell.IsAdvancedMode && logicalWidth >= 1080;
        }
    }

    private CancellationTokenSource? _pageAnimCts;

    /// <summary>
    /// Ensures page switches settle immediately at full opacity without allocating a full-window
    /// offscreen Skia compositing layer (SaveLayer) on every tab switch.
    /// </summary>
    private void RunPageEnterAnimation()
    {
        if (PageHost is null)
        {
            return;
        }

        _pageAnimCts?.Cancel();
        _pageAnimCts?.Dispose();
        _pageAnimCts = null;
        PageHost.Opacity = 1;
    }

    /// <summary>
    /// Reuses the instantiated <see cref="Control"/> for each <see cref="PageViewModel"/> instance
    /// across sidebar tab switches so Avalonia does not re-parse XAML or rebuild visual trees on
    /// every navigation click.
    /// </summary>
    private sealed class CachedPageViewTemplate : IDataTemplate
    {
        private readonly DataTemplates _templates;
        private readonly Dictionary<object, Control> _cache;

        public CachedPageViewTemplate(DataTemplates templates, Dictionary<object, Control> cache)
        {
            _templates = templates;
            _cache = cache;
        }

        public bool Match(object? data) => data is PageViewModel;

        public Control? Build(object? param)
        {
            if (param is null)
            {
                return null;
            }

            if (_cache.TryGetValue(param, out var existing) && existing.Parent is null)
            {
                return existing;
            }

            for (var i = 0; i < _templates.Count; i++)
            {
                var template = _templates[i];
                if (template.Match(param))
                {
                    var built = template.Build(param);
                    if (built is not null && existing is null)
                    {
                        _cache[param] = built;
                    }

                    return built;
                }
            }

            return null;
        }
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

    private void ApplyWindowLayoutForMode(UiMode mode)
    {
        var mini = mode == UiMode.Mini;
        if (RootLayout?.ColumnDefinitions.Count >= 2)
        {
            RootLayout.ColumnDefinitions[0].Width = mini
                ? new GridLength(0)
                : new GridLength(SidebarExpandedWidth);
        }

        if (_appliedWindowMode == mode)
        {
            UpdateResponsiveChrome();
            return;
        }

        if (_appliedWindowMode == UiMode.Advanced && Width >= FullWindowMinWidth && Height >= FullWindowMinHeight)
        {
            _expandedWindowSize = new Size(Width, Height);
        }

        _appliedWindowMode = mode;
        if (mini)
        {
            if (WindowState == WindowState.Maximized)
            {
                WindowState = WindowState.Normal;
            }

            MinWidth = MiniWindowMinWidth;
            MinHeight = MiniWindowMinHeight;
            Width = MiniWindowDefaultWidth;
            Height = MiniWindowDefaultHeight;
        }
        else if (mode == UiMode.Simple)
        {
            if (WindowState == WindowState.Maximized)
            {
                WindowState = WindowState.Normal;
            }

            MinWidth = FullWindowMinWidth;
            MinHeight = FullWindowMinHeight;
            Width = SimpleWindowDefaultWidth;
            Height = SimpleWindowDefaultHeight;
        }
        else
        {
            MinWidth = FullWindowMinWidth;
            MinHeight = FullWindowMinHeight;
            Width = Math.Max(FullWindowMinWidth, _expandedWindowSize.Width);
            Height = Math.Max(FullWindowMinHeight, _expandedWindowSize.Height);
        }

        // Fit cleanly inside the active monitor's working area so nothing clips or needs manual resizing.
        FitToWorkingArea();
        UpdateResponsiveChrome();
    }

    private void OnVisualEffectsChanged(object? sender, EventArgs e) => ApplyBackdrop();

    private static readonly FontFamily SovereignBodyFont = new("avares://LockTier.UI.Avalonia/Assets/Fonts#Inter");
    private static readonly FontFamily DefaultBodyFont = new("Segoe UI Variable Text, Segoe UI, Inter, Noto Sans");

    private void OnThemeVariantChanged(object? sender, EventArgs e)
    {
        ApplyThemeTypography();
        ApplyBackdrop();
        UpdateThemeBackground();
        ForceSyncWindowAndTrayIcon();
    }

    private void UpdateThemeBackground()
    {
        if (ThemeBackgroundImage is null)
        {
            return;
        }

        var (assetUri, opacity) = ResolveActiveThemeBackground();
        if (assetUri is null)
        {
            ThemeBackgroundImage.IsVisible = false;
            ThemeBackgroundImage.Source = null;
            _themeBackgroundBitmap?.Dispose();
            _themeBackgroundBitmap = null;
            _themeBackgroundAssetUri = null;
            return;
        }

        ThemeBackgroundImage.Opacity = opacity;
        if (string.Equals(_themeBackgroundAssetUri, assetUri, StringComparison.Ordinal) &&
            _themeBackgroundBitmap is not null)
        {
            ThemeBackgroundImage.Source = _themeBackgroundBitmap;
            ThemeBackgroundImage.IsVisible = true;
            return;
        }

        try
        {
            using var stream = AssetLoader.Open(new Uri(assetUri));
            var decoded = Bitmap.DecodeToWidth(stream, 1280, BitmapInterpolationMode.MediumQuality);
            ThemeBackgroundImage.Source = decoded;
            ThemeBackgroundImage.IsVisible = true;
            _themeBackgroundBitmap?.Dispose();
            _themeBackgroundBitmap = decoded;
            _themeBackgroundAssetUri = assetUri;
        }
        catch
        {
            ThemeBackgroundImage.IsVisible = false;
        }
    }

    private (string? AssetUri, double Opacity) ResolveActiveThemeBackground()
    {
        if (_shell is not null)
        {
            if (_shell.IsDarkTheme) return ("avares://LockTier.UI.Avalonia/Assets/theme-dark-2030-bg.jpg", 0.96);
            if (_shell.IsMidnightTheme) return ("avares://LockTier.UI.Avalonia/Assets/theme-midnight-2030-bg.jpg", 0.96);
            if (_shell.IsWarmTheme) return ("avares://LockTier.UI.Avalonia/Assets/theme-warm-2030-bg.jpg", 1.0);
            if (_shell.IsGlassDarkTheme) return ("avares://LockTier.UI.Avalonia/Assets/theme-glass-dark-2030-bg.jpg", 0.96);
            if (_shell.IsGlassLight) return ("avares://LockTier.UI.Avalonia/Assets/theme-glass-light-2030-bg.jpg", 0.68);
            return (null, 1.0);
        }

        if (ActualThemeVariant.Equals(LockTierThemeVariants.DarkMidnight))
            return ("avares://LockTier.UI.Avalonia/Assets/theme-midnight-2030-bg.jpg", 0.96);
        if (ActualThemeVariant.Equals(LockTierThemeVariants.LightWarm))
            return ("avares://LockTier.UI.Avalonia/Assets/theme-warm-2030-bg.jpg", 1.0);
        if (ActualThemeVariant.Equals(LockTierThemeVariants.GlassDark))
            return ("avares://LockTier.UI.Avalonia/Assets/theme-glass-dark-2030-bg.jpg", 0.96);
        if (ActualThemeVariant.Equals(LockTierThemeVariants.GlassLight))
            return ("avares://LockTier.UI.Avalonia/Assets/theme-glass-light-2030-bg.jpg", 0.68);
        if (ActualThemeVariant.Equals(ThemeVariant.Dark))
            return ("avares://LockTier.UI.Avalonia/Assets/theme-dark-2030-bg.jpg", 0.96);

        return (null, 1.0);
    }

    private void OnFontPresetChanged() => ApplyThemeTypography();

    private void ApplyThemeTypography()
    {
        var isSovereign = ActualThemeVariant.Equals(LockTierThemeVariants.SovereignPlatinum)
            || ActualThemeVariant.Equals(LockTierThemeVariants.SovereignLight);
        var preset = FontPresetStore.Load();
        var bodyFont = FontPresetStore.ResolveBodyFont(preset, isSovereign);
        var headingFont = FontPresetStore.ResolveHeadingFont(preset, isSovereign);
        FontFamily = bodyFont;

        if (Application.Current is { } application)
        {
            application.Resources["LockTier.Font.Sans"] = bodyFont;
            application.Resources["LockTier.Font.Editorial"] = headingFont;
            var isAutoNonSovereign = !isSovereign && string.Equals(preset, FontPresetStore.Auto, StringComparison.Ordinal);
            application.Resources["LockTier.Font.Display"] = isAutoNonSovereign
                ? new FontFamily("SF Pro Display, Segoe UI Variable Display, Inter, Cantarell, Ubuntu, Segoe UI")
                : headingFont;
            application.Resources["LockTier.Font.Body"] = isAutoNonSovereign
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
        ActualThemeVariant.Equals(LockTierThemeVariants.GlassDark)
        || ActualThemeVariant.Equals(LockTierThemeVariants.GlassLight);

    private bool IsGlassLight() => ActualThemeVariant.Equals(LockTierThemeVariants.GlassLight);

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

    private void OnTotalScanClicked(object? sender, RoutedEventArgs e)
    {
        AlertsPopup.IsOpen = false;
        UpdatePopup.IsOpen = false;
        TotalScanPopup.IsOpen = true;
        if (DataContext is ShellViewModel shell && !shell.IsTotalScanRunning)
        {
            _ = shell.RunTotalScanCommand.ExecuteAsync(null);
        }
    }

    private void OnTotalScanCloseClicked(object? sender, RoutedEventArgs e) =>
        TotalScanPopup.IsOpen = false;

    private void OnTotalScanInspectClicked(object? sender, RoutedEventArgs e)
    {
        if (sender is Button { DataContext: TotalScanFindingItem item } && DataContext is ShellViewModel shell)
        {
            shell.InspectTotalScanItemCommand.Execute(item);
            TotalScanPopup.IsOpen = false;
        }
    }

    private void OnUpdateClicked(object? sender, RoutedEventArgs e)
    {
        AlertsPopup.IsOpen = false;
        TotalScanPopup.IsOpen = false;
        UpdatePopup.IsOpen = !UpdatePopup.IsOpen;
    }

    private void OnUpdateDismissClicked(object? sender, RoutedEventArgs e) =>
        UpdatePopup.IsOpen = false;

    private void OnAlertsClicked(object? sender, RoutedEventArgs e)
    {
        UpdatePopup.IsOpen = false;
        TotalScanPopup.IsOpen = false;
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

    private bool IsAppLightTheme()
    {
        var variant = Application.Current?.ActualThemeVariant ?? ActualThemeVariant;
        return variant == global::Avalonia.Styling.ThemeVariant.Light
            || variant.InheritVariant == global::Avalonia.Styling.ThemeVariant.Light;
    }

    private void UpdateWindowDefenseIcon(int defenseVisualState)
    {
        var isLightTheme = IsAppLightTheme();
        if (_lastDefenseVisualState == defenseVisualState && _lastTaskbarLight == isLightTheme)
        {
            return;
        }

        _lastDefenseVisualState = defenseVisualState;
        _lastTaskbarLight = isLightTheme;
        try
        {
            WindowIcon selectedIcon;
            if (isLightTheme)
            {
                _lightActiveWindowIcon ??= new WindowIcon(AssetLoader.Open(
                    new Uri("avares://LockTier.UI.Avalonia/Assets/locktier-light-active.ico")));
                _lightPartialWindowIcon ??= new WindowIcon(AssetLoader.Open(
                    new Uri("avares://LockTier.UI.Avalonia/Assets/locktier-light-partial.ico")));
                _lightInactiveWindowIcon ??= new WindowIcon(AssetLoader.Open(
                    new Uri("avares://LockTier.UI.Avalonia/Assets/locktier-light-inactive.ico")));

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
                    new Uri("avares://LockTier.UI.Avalonia/Assets/locktier-active.ico")));
                _partialWindowIcon ??= new WindowIcon(AssetLoader.Open(
                    new Uri("avares://LockTier.UI.Avalonia/Assets/locktier-partial.ico")));
                _inactiveWindowIcon ??= new WindowIcon(AssetLoader.Open(
                    new Uri("avares://LockTier.UI.Avalonia/Assets/locktier-inactive.ico")));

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
                    2 => "LockTier — All Defenses Active",
                    1 => "LockTier — Partial / Degraded Protection",
                    _ => "LockTier — All Defenses Off",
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
