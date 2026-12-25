// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Avalonia.Threading;
using LockTier.Core;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

/// <summary>
/// Small always-on-top notification card shown near the clock. It is used only while the main
/// window is minimized, hidden in the tray or inactive; the opt-out is the notification setting,
/// separate from the visible tray icon.
/// </summary>
public static class LockTierAlertService
{
    private static IBrush Surface => LockTierDialogTheme.Surface;
    private static IBrush WindowBackground => LockTierDialogTheme.WindowBackground;
    private static IBrush Border => LockTierDialogTheme.Border;
    private static IBrush Primary => LockTierDialogTheme.TextPrimary;
    private static IBrush Muted => LockTierDialogTheme.TextMuted;
    private static IBrush Critical => LockTierDialogTheme.Critical;
    /// <summary>
    /// Maximum number of toasts waiting behind the one currently on screen. A burst of detections
    /// (for example hundreds of findings per second) is still recorded in Alert Center history but
    /// cannot build an unbounded chain of topmost windows.
    /// </summary>
    internal const int MaxPendingToasts = 4;

    private static readonly Queue<AlertRequest> Pending = new();
    private static Func<Window?>? _windowProvider;
    private static Action? _showWindow;
    private static Action<Type, IReadOnlyList<string>>? _navigate;
    private static Window? _current;
    private static bool _currentIsForced;
    private static long _currentShownAtTicks;
    private static long _currentMaxLifetimeMs;
    private static Func<bool>? _fullscreenOverrideForTests;
    private static Func<bool>? _suppressUserPromptsOverrideForTests;
    private static long _lastPolicyCheckTicks = -1;
    private static bool _cachedSuppressUserPrompts;

    /// <summary>Test seam for deterministic fullscreen / Focus Assist suppression checks.</summary>
    internal static Func<bool>? FullscreenOverrideForTests
    {
        get => _fullscreenOverrideForTests;
        set => _fullscreenOverrideForTests = value;
    }

    /// <summary>Test seam for deterministic MDM Zero-Popup Managed Mode checks.</summary>
    internal static Func<bool>? SuppressUserPromptsOverrideForTests
    {
        get => _suppressUserPromptsOverrideForTests;
        set => _suppressUserPromptsOverrideForTests = value;
    }

    private static bool IsManagedZeroPopupActive()
    {
        if (_suppressUserPromptsOverrideForTests is not null)
        {
            return _suppressUserPromptsOverrideForTests();
        }

        var now = Environment.TickCount64;
        if (_lastPolicyCheckTicks >= 0 && now - _lastPolicyCheckTicks < 15_000)
        {
            return _cachedSuppressUserPrompts;
        }

        _lastPolicyCheckTicks = now;
        try
        {
            var license = LockTierLicenseVerifier.LoadFromMachineOrEnvironment();
            var policy = EnterpriseManagedPolicy.Load(license);
            _cachedSuppressUserPrompts = policy.IsEnforced && policy.SuppressUserPrompts;
        }
        catch
        {
            // Fail closed: an unexpected license/policy load failure must not silently re-enable
            // desktop popups on a managed endpoint. Alerts still record in AlertCenter history.
            _cachedSuppressUserPrompts = true;
        }

        return _cachedSuppressUserPrompts;
    }

    /// <summary>
    /// Runs an alert callback (toast click, bell history click, navigation) without letting a stale
    /// finding or a disposed page take down the UI thread. Callbacks are best-effort by design.
    /// </summary>
    internal static void InvokeAlertAction(Action? action)
    {
        if (action is null)
        {
            return;
        }

        try
        {
            action();
        }
        catch
        {
            // A toast/history entry can outlive the finding or page it referred to.
        }
    }

    public static void Configure(
        Func<Window?> windowProvider,
        Action showWindow,
        Action<Type, IReadOnlyList<string>>? navigate = null)
    {
        _windowProvider = windowProvider ?? throw new ArgumentNullException(nameof(windowProvider));
        _showWindow = showWindow ?? throw new ArgumentNullException(nameof(showWindow));
        _navigate = navigate;
    }

    public static void Show(
        string title,
        string message,
        Action? onOpen = null,
        bool force = false,
        Type? page = null,
        IReadOnlyList<string>? focusApps = null,
        TimeSpan? lifetime = null,
        bool critical = false)
    {
        if (!Dispatcher.UIThread.CheckAccess())
        {
            Dispatcher.UIThread.Post(() => Show(title, message, onOpen, force, page, focusApps, lifetime, critical));
            return;
        }

        if (!force && !NotificationSettingsStore.Enabled)
        {
            return;
        }

        // Record alerts in the in-app bell history only while notifications are enabled (or forced
        // by an explicit preview), so switching notifications off also keeps the red badge quiet.
        AlertCenter.Record(title, message, page, focusApps, onOpen, critical);

        // MDM Zero-Popup Managed Mode suppresses every desktop toast, including forced/preview
        // alerts; the alert above is already recorded in AlertCenter history.
        if (IsManagedZeroPopupActive())
        {
            return;
        }

        if (Pending.Count >= MaxPendingToasts)
        {
            return;
        }

        if (!force && !ShouldNotify(critical))
        {
            return;
        }

        // Recover automatically if a prior toast was left invisible or wedged past its maximum lifetime.
        EvictStaleCurrentToastIfNeeded();

        Pending.Enqueue(new AlertRequest(
            title,
            message,
            onOpen,
            force,
            page,
            focusApps ?? [],
            lifetime ?? (critical ? TimeSpan.FromSeconds(10) : TimeSpan.FromSeconds(8)),
            critical));
        ShowNext();
    }

    /// <summary>
    /// Clears stale queued background toasts when the user opens or restores the LockTier window,
    /// preventing a sudden burst of popups on top of the active app (all entries remain in Alert Center).
    /// </summary>
    public static void DismissPendingOnWindowShown()
    {
        if (!Dispatcher.UIThread.CheckAccess())
        {
            Dispatcher.UIThread.Post(DismissPendingOnWindowShown);
            return;
        }

        Pending.Clear();
        if (_current is { } active && !_currentIsForced)
        {
            _current = null;
            _currentIsForced = false;
            try
            {
                active.Close();
            }
            catch
            {
            }
        }
    }

    private static void EvictStaleCurrentToastIfNeeded()
    {
        if (_current is null)
        {
            return;
        }

        var now = Environment.TickCount64;
        var expired = _currentShownAtTicks > 0 && (now - _currentShownAtTicks) > _currentMaxLifetimeMs;
        var invisible = !_current.IsVisible;
        if (!expired && !invisible)
        {
            return;
        }

        var stale = _current;
        _current = null;
        _currentIsForced = false;
        try
        {
            stale.Close();
        }
        catch
        {
        }
    }

    private static bool ShouldNotify(bool critical = false)
    {
        if (!NotificationSettingsStore.Enabled)
        {
            return false;
        }

        // Enterprise / SME MDM Zero-Popup Managed Mode: suppress desktop toast popups
        // while keeping silent Alert Center history and SIEM/Fleet forwarding active.
        if (IsManagedZeroPopupActive())
        {
            return false;
        }

        // Never pop up a topmost toast while the user is in a fullscreen game, borderless
        // fullscreen app, or Windows Focus Assist / Presentation Mode — prevents kicking players
        // out of games while still logging the alert quietly in the in-app bell history.
        if (IsUserInFullscreenOrGamingMode())
        {
            return false;
        }

        var window = _windowProvider?.Invoke();
        if (window is null)
        {
            return false;
        }

        // Critical threats (malware, ransomware, ClickFix, Crypto-Clipper, High-Conf Neural) still
        // pop an alert card even if the user is looking at another page inside LockTier.
        if (critical)
        {
            return true;
        }

        return !window.IsVisible ||
               window.WindowState == WindowState.Minimized ||
               !window.IsActive;
    }

    private static bool IsUserInFullscreenOrGamingMode()
    {
        if (_fullscreenOverrideForTests is not null)
        {
            return _fullscreenOverrideForTests();
        }

        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            // 1. Native Windows check: Direct3D exclusive fullscreen (3), Busy/Fullscreen (2),
            //    Presentation Mode (4), or Quiet Time / Focus Assist (6).
            if (SHQueryUserNotificationState(out var state) == 0 && state is 2 or 3 or 4 or 6)
            {
                return true;
            }

            // 2. Borderless-fullscreen game check: if the active foreground window covers the full
            //    monitor bounds (excluding desktop shell/explorer), suppress popups so we never
            //    steal focus or cover a borderless fullscreen game.
            var hwnd = GetForegroundWindow();
            if (hwnd == IntPtr.Zero || hwnd == GetDesktopWindow() || hwnd == GetShellWindow())
            {
                return false;
            }

            var monitor = MonitorFromWindow(hwnd, MonitorDefaultToNearest);
            if (monitor == IntPtr.Zero)
            {
                return false;
            }

            var monitorInfo = new MonitorInfo { Size = Marshal.SizeOf<MonitorInfo>() };
            if (!GetMonitorInfo(monitor, ref monitorInfo) || !GetWindowRect(hwnd, out var rect))
            {
                return false;
            }

            var m = monitorInfo.Monitor;
            var coversMonitor =
                rect.Left <= m.Left &&
                rect.Top <= m.Top &&
                rect.Right >= m.Right &&
                rect.Bottom >= m.Bottom;
            return coversMonitor;
        }
        catch
        {
            return false;
        }
    }

    private const uint MonitorDefaultToNearest = 2;

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeRect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MonitorInfo
    {
        public int Size;
        public NativeRect Monitor;
        public NativeRect Work;
        public uint Flags;
    }

    [DllImport("shell32.dll")]
    private static extern int SHQueryUserNotificationState(out int pquns);

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern IntPtr GetDesktopWindow();

    [DllImport("user32.dll")]
    private static extern IntPtr GetShellWindow();

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromWindow(IntPtr hwnd, uint dwFlags);

    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    private static extern bool GetMonitorInfo(IntPtr hMonitor, ref MonitorInfo lpmi);

    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr hWnd, out NativeRect lpRect);

    private static void ShowNext()
    {
        EvictStaleCurrentToastIfNeeded();
        if (_current is not null || Pending.Count == 0)
        {
            return;
        }

        // Drop only the queued non-critical entries that are no longer allowed (for example the
        // main window became active again), so a critical alert queued behind them still shows.
        // Notify Off / fullscreen / missing window makes ShouldNotify false for every entry, so the
        // whole queue drains quietly while every alert stays in Alert Center history.
        AlertRequest? next = null;
        while (Pending.Count > 0)
        {
            var candidate = Pending.Dequeue();
            if (!IsManagedZeroPopupActive() && (candidate.Force || ShouldNotify(candidate.Critical)))
            {
                next = candidate;
                break;
            }
        }

        if (next is null)
        {
            return;
        }

        // Coalesce burst alerts waiting behind this toast into one summary card instead of
        // playing a long cascade of sequential popup windows.
        var coalescedExtra = 0;
        var hadCritical = next.Critical;
        while (Pending.Count > 0)
        {
            var extra = Pending.Dequeue();
            if (!IsManagedZeroPopupActive() && (extra.Force || ShouldNotify(extra.Critical)))
            {
                coalescedExtra++;
                hadCritical |= extra.Critical;
            }
        }

        if (coalescedExtra > 0)
        {
            next = next with
            {
                Title = $"{next.Title} (+{coalescedExtra} more)",
                Message = $"{next.Message} (+{coalescedExtra} additional alert(s) in Notifications.)",
                Critical = hadCritical,
            };
        }

        var toast = BuildWindow(next);
        _current = toast;
        _currentIsForced = next.Force;
        _currentShownAtTicks = Environment.TickCount64;
        _currentMaxLifetimeMs = Math.Max(15_000, (long)next.Lifetime.TotalMilliseconds + 20_000);
        toast.Closed += (_, _) =>
        {
            if (ReferenceEquals(_current, toast))
            {
                _current = null;
                _currentIsForced = false;
            }

            Dispatcher.UIThread.Post(ShowNext);
        };
        try
        {
            toast.Show();
        }
        catch
        {
            if (ReferenceEquals(_current, toast))
            {
                _current = null;
                _currentIsForced = false;
            }
        }
    }

    private static Window BuildWindow(AlertRequest request)
    {
        var toast = new Window
        {
            Width = 380,
            SizeToContent = SizeToContent.Height,
            CanResize = false,
            ShowInTaskbar = false,
            ShowActivated = false,
            Topmost = true,
            Opacity = 0,
            WindowStartupLocation = WindowStartupLocation.Manual,
            WindowDecorations = WindowDecorations.None,
            Background = WindowBackground,
        };

        var icon = new Image
        {
            Source = new Bitmap(AssetLoader.Open(
                new Uri("avares://LockTier.UI.Avalonia/Assets/locktier-icon.png"))),
            Width = 22,
            Height = 22,
            Stretch = Stretch.Uniform,
            VerticalAlignment = VerticalAlignment.Center,
        };

        var heading = new TextBlock
        {
            Text = request.Critical ? "LOCKTIER · CRITICAL THREAT" : "LockTier",
            Foreground = Critical,
            FontSize = 10,
            FontWeight = FontWeight.Bold,
            VerticalAlignment = VerticalAlignment.Center,
        };

        var title = new TextBlock
        {
            Text = request.Title,
            Foreground = Primary,
            FontSize = 13,
            FontWeight = FontWeight.SemiBold,
            TextWrapping = TextWrapping.Wrap,
        };

        var message = new TextBlock
        {
            Text = request.Message,
            Foreground = Muted,
            FontSize = 11,
            TextWrapping = TextWrapping.Wrap,
        };

        var open = new Button
        {
            Content = AlertRecord.ActionTextFor(request.Page),
            Padding = new Thickness(12, 6),
            Background = LockTierDialogTheme.Accent,
            Foreground = LockTierDialogTheme.AccentContrast,
            BorderBrush = LockTierDialogTheme.Accent,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Classes = { "primary" },
        };

        var close = new Button
        {
            Content = "\u00D7",
            Width = 30,
            Height = 28,
            Padding = new Thickness(0),
            HorizontalContentAlignment = HorizontalAlignment.Center,
            VerticalContentAlignment = VerticalAlignment.Center,
            Background = LockTierDialogTheme.SurfaceAlt,
            Foreground = Primary,
            BorderBrush = Border,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
        };

        var header = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            Children = { icon, heading },
        };

        var actions = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Spacing = 8,
            HorizontalAlignment = HorizontalAlignment.Right,
            Children = { open, close },
        };

        var content = new StackPanel { Spacing = 8, Children = { header, title, message, actions } };
        var card = new Border
        {
            Background = Surface,
            BorderBrush = request.Critical ? Critical : Border,
            BorderThickness = new Thickness(request.Critical ? 1.5 : 1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(14),
            Cursor = new Cursor(StandardCursorType.Hand),
            Child = content,
        };

        void InvokeOpen()
        {
            toast.Close();
            // Always bring the main window to foreground and navigate to the target page first,
            // then invoke OnOpen so the exact finding/hit is pre-selected in the Inspector.
            // Each step is isolated: a stale finding behind the toast must never crash the UI thread.
            InvokeAlertAction(_showWindow);
            if (request.Page is not null)
            {
                InvokeAlertAction(() => _navigate?.Invoke(request.Page, request.FocusApps));
            }

            InvokeAlertAction(request.OnOpen);
        }

        toast.Content = card;
        // Pre-position before Show() using the main window's primary screen so the toast never flashes
        // at (0, 0) in the top-left corner before snapping to the bottom-right working area.
        Position(toast);
        toast.Opened += (_, _) =>
        {
            Position(toast);
            Dispatcher.UIThread.Post(
                () =>
                {
                    Position(toast);
                    toast.Opacity = 1;
                },
                DispatcherPriority.Render);
        };
        open.Click += (_, _) => InvokeOpen();
        close.Click += (_, _) => toast.Close();
        card.PointerPressed += (_, args) =>
        {
            if (args.Source is Control src && (ReferenceEquals(src, close) || ReferenceEquals(src, open)))
            {
                return;
            }

            InvokeOpen();
        };

        var closed = false;
        var timer = new DispatcherTimer { Interval = request.Lifetime };
        timer.Tick += (_, _) =>
        {
            timer.Stop();
            toast.Close();
        };
        // Hard upper-bound watchdog so hovering or missed PointerExited events can never wedge _current forever.
        var maxWatchdog = new DispatcherTimer { Interval = request.Lifetime + TimeSpan.FromSeconds(20) };
        maxWatchdog.Tick += (_, _) =>
        {
            maxWatchdog.Stop();
            timer.Stop();
            toast.Close();
        };
        timer.Start();
        maxWatchdog.Start();
        toast.PointerEntered += (_, _) => timer.Stop();
        toast.PointerExited += (_, _) =>
        {
            if (!closed)
            {
                timer.Start();
            }
        };
        toast.Closed += (_, _) =>
        {
            closed = true;
            timer.Stop();
            maxWatchdog.Stop();
        };
        return toast;
    }

    private static void Position(Window toast)
    {
        try
        {
            var host = _windowProvider?.Invoke();
            var screen = toast.Screens?.Primary ?? host?.Screens?.Primary;
            if (screen is null)
            {
                return;
            }

            var scaling = toast.RenderScaling > 0
                ? toast.RenderScaling
                : (host is { RenderScaling: > 0 } ? host.RenderScaling : screen.Scaling);
            if (scaling <= 0)
            {
                scaling = 1;
            }

            var width = (int)Math.Ceiling(380 * scaling);
            var height = (int)Math.Ceiling(
                (toast.Bounds.Height > 20 ? toast.Bounds.Height : 156) * scaling);
            var area = screen.WorkingArea;
            toast.Position = new PixelPoint(
                Math.Max(area.X, area.Right - width - 16),
                Math.Max(area.Y, area.Bottom - height - 16));
        }
        catch (InvalidOperationException)
        {
        }
    }

    private sealed record AlertRequest(
        string Title,
        string Message,
        Action? OnOpen,
        bool Force,
        Type? Page,
        IReadOnlyList<string> FocusApps,
        TimeSpan Lifetime,
        bool Critical);
}
