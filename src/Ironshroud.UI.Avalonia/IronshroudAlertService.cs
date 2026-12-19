// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Avalonia.Threading;
using Ironshroud.Presentation;

namespace Ironshroud.UI.Avalonia;

/// <summary>
/// Small always-on-top notification card shown near the clock. It is used only while the main
/// window is minimized, hidden in the tray or inactive; the opt-out is the notification setting,
/// separate from the visible tray icon.
/// </summary>
public static class IronshroudAlertService
{
    private static IBrush Surface => IronshroudDialogTheme.Surface;
    private static IBrush WindowBackground => IronshroudDialogTheme.WindowBackground;
    private static IBrush Border => IronshroudDialogTheme.Border;
    private static IBrush Primary => IronshroudDialogTheme.TextPrimary;
    private static IBrush Muted => IronshroudDialogTheme.TextMuted;
    private static IBrush Critical => IronshroudDialogTheme.Critical;
    private static readonly Queue<AlertRequest> Pending = new();
    private static Func<Window?>? _windowProvider;
    private static Action? _showWindow;
    private static Action<Type, IReadOnlyList<string>>? _navigate;
    private static Window? _current;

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
        TimeSpan? lifetime = null)
    {
        if (!Dispatcher.UIThread.CheckAccess())
        {
            Dispatcher.UIThread.Post(() => Show(title, message, onOpen, force, page, focusApps, lifetime));
            return;
        }

        if (!force && !NotificationSettingsStore.Enabled)
        {
            return;
        }

        // Record alerts in the in-app bell history only while notifications are enabled (or forced
        // by an explicit preview), so switching notifications off also keeps the red badge quiet.
        AlertCenter.Record(title, message, page, focusApps);

        if (!force && !ShouldNotify())
        {
            return;
        }

        Pending.Enqueue(new AlertRequest(
            title,
            message,
            onOpen,
            force,
            page,
            focusApps ?? [],
            lifetime ?? TimeSpan.FromSeconds(12)));
        ShowNext();
    }

    private static bool ShouldNotify()
    {
        if (!NotificationSettingsStore.Enabled)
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

        return !window.IsVisible ||
               window.WindowState == WindowState.Minimized ||
               !window.IsActive;
    }

    private static bool IsUserInFullscreenOrGamingMode()
    {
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
        if (_current is not null || Pending.Count == 0)
        {
            return;
        }

        if (!Pending.Peek().Force && !ShouldNotify())
        {
            Pending.Clear();
            return;
        }

        var request = Pending.Dequeue();
        var toast = BuildWindow(request);
        _current = toast;
        toast.Closed += (_, _) =>
        {
            _current = null;
            Dispatcher.UIThread.Post(ShowNext);
        };
        toast.Show();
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
            WindowStartupLocation = WindowStartupLocation.Manual,
            WindowDecorations = WindowDecorations.None,
            Background = WindowBackground,
        };

        var icon = new Image
        {
            Source = new Bitmap(AssetLoader.Open(
                new Uri("avares://Ironshroud.UI.Avalonia/Assets/ironshroud-icon.png"))),
            Width = 22,
            Height = 22,
            Stretch = Stretch.Uniform,
            VerticalAlignment = VerticalAlignment.Center,
        };

        var heading = new TextBlock
        {
            Text = "IronShroud",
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
            Background = IronshroudDialogTheme.Accent,
            Foreground = IronshroudDialogTheme.AccentContrast,
            BorderBrush = IronshroudDialogTheme.Accent,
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
            Background = IronshroudDialogTheme.SurfaceAlt,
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
            BorderBrush = Border,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(14),
            Child = content,
        };

        toast.Content = card;
        toast.Opened += (_, _) => Dispatcher.UIThread.Post(
            () => Position(toast),
            DispatcherPriority.Background);
        open.Click += (_, _) =>
        {
            toast.Close();
            if (request.OnOpen is not null)
            {
                request.OnOpen();
                return;
            }

            // Bring the shell back first, then select the page the alert belongs to.
            _showWindow?.Invoke();
            if (request.Page is not null)
            {
                _navigate?.Invoke(request.Page, request.FocusApps);
            }
        };
        close.Click += (_, _) => toast.Close();

        var closed = false;
        var timer = new DispatcherTimer { Interval = request.Lifetime };
        timer.Tick += (_, _) =>
        {
            timer.Stop();
            toast.Close();
        };
        timer.Start();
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
        };
        return toast;
    }

    private static void Position(Window toast)
    {
        try
        {
            var screen = toast.Screens.Primary;
            if (screen is null)
            {
                return;
            }

            var scaling = toast.RenderScaling <= 0 ? 1 : toast.RenderScaling;
            var width = (int)Math.Ceiling(380 * scaling);
            var height = (int)Math.Ceiling(
                (toast.Bounds.Height > 20 ? toast.Bounds.Height : 150) * scaling);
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
        TimeSpan Lifetime);
}
