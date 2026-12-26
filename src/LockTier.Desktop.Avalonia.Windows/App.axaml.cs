// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Runtime;
using System.Runtime.InteropServices;
using System.Threading;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Platform;
using Avalonia.Styling;
using Avalonia.Threading;
using LockTier.Contracts.Monitoring;
using LockTier.Contracts.NetworkRecovery;
using LockTier.Infrastructure.Windows;
using LockTier.Infrastructure.Windows.IpHelper;
using LockTier.Infrastructure.Windows.Modules;
using LockTier.Persistence;
using LockTier.Presentation;
using LockTier.UI.Avalonia;

namespace LockTier.Desktop.Avalonia.Windows;

[SuppressMessage("Design", "CA1001:Types that own disposable fields should be disposable", Justification = "The Avalonia application lifetime owns shutdown.")]
public partial class App : Application
{
    internal static SingleInstanceGuard? SingleInstance { get; set; }

    private ShellViewModel? _shell;
    private BundledServiceHost? _serviceHost;
    private MainWindow? _window;
    private TrayIcon? _tray;
    private ModuleWindowHider? _moduleWindowHider;
    private IDisposable? _storageMaintenance;
    private SingleInstanceGuard? _ownedFallbackInstance;
    private volatile bool _exiting;
    private volatile bool _allowExit;
    private long _lastMemoryTrimTicks;

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetProcessWorkingSetSize(nint hProcess, nint dwMinimumWorkingSetSize, nint dwMaximumWorkingSetSize);

    private volatile bool _isWindowHiddenOrMinimized;

    private void StartPeriodicTrayMemoryTrim()
    {
        _ = Task.Run(async () =>
        {
            try
            {
                using var timer = new PeriodicTimer(TimeSpan.FromMinutes(15));
                while (await timer.WaitForNextTickAsync().ConfigureAwait(false))
                {
                    if (_exiting) return;
                    if (_isWindowHiddenOrMinimized)
                    {
                        TrimWorkingSetNow();
                    }
                }
            }
            catch
            {
                // Best-effort periodic memory trim while hidden in tray.
            }
        });
    }

    private void TrimWorkingSetNow()
    {
        if (_exiting) return;
        GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
        GC.Collect(2, GCCollectionMode.Aggressive, blocking: false, compacting: true);
        GC.WaitForPendingFinalizers();
        if (OperatingSystem.IsWindows())
        {
            using var current = Process.GetCurrentProcess();
            _ = SetProcessWorkingSetSize(current.Handle, (nint)(-1), (nint)(-1));
        }
    }

    private void ScheduleTrayMemoryTrim()
    {
        var nowTicks = DateTimeOffset.UtcNow.Ticks;
        var prevTicks = Interlocked.Read(ref _lastMemoryTrimTicks);
        if (nowTicks - prevTicks < TimeSpan.FromSeconds(60).Ticks)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _lastMemoryTrimTicks, nowTicks, prevTicks) != prevTicks)
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                TrimWorkingSetNow();
            }
            catch
            {
                // Best-effort background memory trim; never disrupt UI or protection.
            }
        });
    }

    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var arguments = desktop.Args ?? [];

            // Program.Main acquires SingleInstance before starting Avalonia so a second launch never
            // enters the dispatcher lifetime; this guard also protects direct test/host launches.
            if (SingleInstance is null)
            {
                _ownedFallbackInstance = SingleInstanceGuard.AcquireOrSignalExisting();
                if (_ownedFallbackInstance is null)
                {
                    return;
                }
            }

            // A complete install must end protected: persist block mode where the guard reads it
            // and prove it with the self-test. Runs off the UI thread so startup stays responsive.
            _ = Task.Run(() =>
            {
                // Migrate legacy user-profile data (Netpetra / Axiom / Ironshroud -> LockTier) in the
                // interactive user session before hook maintenance runs, because LockTier.Service runs as
                // LocalSystem and cannot migrate %LOCALAPPDATA% for the signed-in desktop user.
                try
                {
                    LegacyDataMigration.Migrate(stopLegacyProcesses: false);
                }
                catch
                {
                    // Legacy data migration is best-effort and must never block startup.
                }

                // LockTier-managed hooks for detected harnesses, off the UI thread so the window is not held
                // back. User-authored hooks are preserved. It still finishes before protection is provisioned.
                AgentHookMaintenance.RunInBackground(
                    AgentHookMaintenance.ProvisionDetectedHooks).GetAwaiter().GetResult();

                try
                {
                    var protection = ProtectionProvisioner.ProvisionAtStartup();
                    if (protection is not null)
                    {
                        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                        PrivacyShieldProvisioner.EnsureAppliedIfPendingAsync(localAppData, CancellationToken.None)
                            .GetAwaiter()
                            .GetResult();
                        if (!LiteModuleRuntime.IsStrictOfflineActive())
                        {
                            _ = LiteModuleRuntime.TryEnsureMembridgedStarted();
                        }

                        var legacyHermesConfig = Path.Combine(localAppData, "hermes", "config.yaml");
                        if (File.Exists(legacyHermesConfig))
                        {
                            TraderShieldProvisioner.ApplyToFile(legacyHermesConfig);
                        }
                        HermesPluginSettings.ApplyToFile(Path.Combine(localAppData, "hermes", "config.yaml"));
                    }
                }
                catch
                {
                    // Protection provisioning is best-effort; the status file records the outcome.
                }
            });

            var useService = arguments.Any(argument =>
                string.Equals(argument, "--service", StringComparison.OrdinalIgnoreCase));

            _serviceHost = new BundledServiceHost();
            ServiceStatusProbe? serviceProbe = null;
            IServiceRequestClient? serviceClient = null;
            IConnectionSnapshotSource source;

            // Always try the bundled service so an installed package works with --service even
            // when no service was started externally. The explicit flag still forces the pipe path.
            var bundledService = _serviceHost.TryStart();
            if (useService || bundledService)
            {
                var client = new ServicePipeClient();
                source = new ServiceSnapshotSource(client);
                serviceProbe = new ServiceStatusProbe(client);
                serviceClient = client;
            }
            else
            {
                source = new IpHelperConnectionSource();
            }

            MainWindow? window = null;
            var interaction = new AvaloniaUserInteraction(() => window);
            var theme = new WindowsThemeService();
            RequestedThemeVariant = theme.Current switch
            {
                UiTheme.Light => ThemeVariant.Light,
                UiTheme.DarkMidnight => LockTierThemeVariants.DarkMidnight,
                UiTheme.LightWarm => LockTierThemeVariants.LightWarm,
                UiTheme.GlassDark => LockTierThemeVariants.GlassDark,
                UiTheme.GlassLight => LockTierThemeVariants.GlassLight,
                UiTheme.MatteCarbon => LockTierThemeVariants.MatteCarbon,
                UiTheme.BrushedPlatinum => LockTierThemeVariants.BrushedPlatinum,
                UiTheme.SovereignPlatinum => LockTierThemeVariants.SovereignPlatinum,
                UiTheme.SovereignLight => LockTierThemeVariants.SovereignLight,
                _ => ThemeVariant.Dark,
            };
            var autostart = new WindowsAutostartService();
            var listenerInspector = new WindowsLoopbackListenerInspector();
            var visualEffects = new WindowsVisualEffectsService();
            NetworkRecoveryClient? networkRecovery = null;
            if (serviceClient is not null)
            {
                // Recovery needs the service because firewall and DNS writes require elevation.
                // It uses a longer request timeout than the read-only UI commands.
                networkRecovery = new NetworkRecoveryClient(
                    new ServicePipeClient(requestTimeout: NetworkRecoveryClient.DefaultRequestTimeout));
            }

            var protector = new DpapiApiKeyProtector();
            _shell = new ShellViewModel(
                source,
                new AvaloniaUiTimerFactory(),
                serviceProbe,
                serviceClient,
                interaction,
                new ProcessActions(),
                theme,
                autostart,
                protector,
                new WindowsDnsAdapterHelper(),
                new AvaloniaSecurityDialogs(() => window),
                new AvaloniaShellActions(() => desktop.Shutdown(), ReleaseSingleInstance),
                new AvaloniaBlackboxDialogs(() => window),
                new LockTier.Persistence.AgentSessionReader(),
                visualEffects,
                networkRecovery is null ? null : networkRecovery.RestoreAsync,
                listenerInspector,
                uiModeService: new WindowsUiModeService());

            window = new MainWindow { DataContext = _shell };
            _window = window;
            desktop.MainWindow = window;
            window.PropertyChanged += (_, change) =>
            {
                if (change.Property == Visual.IsVisibleProperty || change.Property == Window.WindowStateProperty)
                {
                    var isVisible = window.IsVisible && window.WindowState != WindowState.Minimized;
                    _isWindowHiddenOrMinimized = !isVisible;
                    _shell?.SetPresentationVisible(isVisible);
                    if (!isVisible)
                    {
                        ScheduleTrayMemoryTrim();
                    }
                }
            };
            LockTierAlertService.Configure(
                () => _window,
                ShowWindow,
                (page, focusApps) => _shell?.NavigateToPage(page, focusApps));
            desktop.ShutdownRequested += (_, _) => _allowExit = true;
            window.Closing += (_, args) =>
            {
                if (_allowExit || _tray is null || !TraySettingsStore.Enabled)
                {
                    return;
                }

                // Closing with tray notifications enabled keeps LockTier in the notification area so
                // an alert can still be shown next to the clock.
                args.Cancel = true;
                window.Hide();
            };

            _shell.SetPresentationVisible(window.IsVisible && window.WindowState != WindowState.Minimized);
            _shell.Start();
            StartNetworkRecovery(networkRecovery);

            var autostartArgument = HasArgument(arguments, "--autostart");
            var startMinimized = HasArgument(arguments, "--start-minimized") ||
                                 (autostartArgument && new StartupSettingsStore().Load().StartMinimized);

            window.Show();
            CreateTrayIcon(desktop);
            (SingleInstance ?? _ownedFallbackInstance)?.StartListening(ShowWindow);
            _moduleWindowHider = new ModuleWindowHider();
            _moduleWindowHider.Start();
            _storageMaintenance = ModuleStorageMaintenance.StartPeriodic();
            StartPeriodicTrayMemoryTrim();

            if (_tray is null)
            {
                // Some shells need the main window to exist before a tray icon can register.
                Dispatcher.UIThread.Post(async () =>
                {
                    await Task.Delay(TimeSpan.FromSeconds(3)).ConfigureAwait(true);
                    if (_tray is null && !_exiting)
                    {
                        CreateTrayIcon(desktop);
                    }
                });
            }

            if (startMinimized && _tray is not null)
            {
                // The desktop lifetime shows MainWindow right after framework initialization, so
                // hiding here would be undone. Post the hide to run once startup has finished.
                Dispatcher.UIThread.Post(window.Hide, DispatcherPriority.Loaded);
            }

            if (!startMinimized && !autostartArgument && !OnboardingStore.IsCompleted)
            {
                Dispatcher.UIThread.Post(async () =>
                {
                    if (!_exiting)
                    {
                        await FirstRunDialog.ShowAsync(window, protector, listenerInspector).ConfigureAwait(true);
                    }
                });
            }

            desktop.Exit += (_, _) => Cleanup();
        }

        base.OnFrameworkInitializationCompleted();
    }

    /// <summary>
    /// Asks the service to save the machine baseline once. The service also captures at its own
    /// start; this call is an idempotent fallback for a service that was already running. A failure
    /// is logged and later reported truthfully as "no saved state"; it never changes the network.
    /// </summary>
    private static void StartNetworkRecovery(NetworkRecoveryClient? recovery)
    {
        if (recovery is null)
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                var result = await recovery.CaptureAsync(CancellationToken.None).ConfigureAwait(false);
                if (result.Status is not (NetworkRecoveryStatus.Succeeded or NetworkRecoveryStatus.AlreadyCaptured))
                {
                    WriteRecoveryLog(
                        $"Recovery baseline not saved: {result.Status}. " +
                        NetworkRecoveryText.Problems(result.Problems));
                }
            }
            catch (Exception exception) when (exception is
                         InvalidOperationException or UnauthorizedAccessException or IOException)
            {
                WriteRecoveryLog($"Recovery baseline request failed: {exception.Message}");
            }
        });
    }

    private static void WriteRecoveryLog(string message)
    {
        try
        {
            var path = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "LockTier",
                "network-recovery.log");
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.AppendAllText(path, $"{DateTimeOffset.UtcNow:O} {message}\n");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static bool HasArgument(IEnumerable<string> arguments, string expected) =>
        arguments.Any(argument =>
            string.Equals(argument, expected, StringComparison.OrdinalIgnoreCase));

    private void ShowWindow() => Dispatcher.UIThread.Post(() =>
    {
        if (_window is null || _exiting)
        {
            return;
        }

        if (!_window.IsVisible)
        {
            _window.Show();
        }

        _window.WindowState = WindowState.Normal;
        _window.Activate();
    });

    private void CreateTrayIcon(IClassicDesktopStyleApplicationLifetime desktop)
    {
        try
        {
            var visualState = _shell?.DefenseVisualState ?? 0;
            var variant = ActualThemeVariant;
            var isLightTheme = variant == ThemeVariant.Light
                || variant.InheritVariant == ThemeVariant.Light;

            var iconUri = (isLightTheme, visualState) switch
            {
                (true, 2) => new Uri("avares://LockTier.UI.Avalonia/Assets/locktier-light-active.ico"),
                (true, 1) => new Uri("avares://LockTier.UI.Avalonia/Assets/locktier-light-partial.ico"),
                (true, _) => new Uri("avares://LockTier.UI.Avalonia/Assets/locktier-light-inactive.ico"),
                (false, 2) => new Uri("avares://LockTier.UI.Avalonia/Assets/locktier-active.ico"),
                (false, 1) => new Uri("avares://LockTier.UI.Avalonia/Assets/locktier-partial.ico"),
                _ => new Uri("avares://LockTier.UI.Avalonia/Assets/locktier-inactive.ico"),
            };
            var icon = new WindowIcon(AssetLoader.Open(iconUri));
            var tray = new TrayIcon
            {
                Icon = icon,
                ToolTipText = visualState switch
                {
                    2 => "LockTier — All Defenses Active",
                    1 => "LockTier — Partial / Degraded Protection",
                    _ => "LockTier — All Defenses Off",
                },
                IsVisible = true,
            };

            var menu = new NativeMenu();
            var openItem = new NativeMenuItem("Open LockTier");
            openItem.Click += (_, _) => ShowWindow();

            var toggleAllItem = new NativeMenuItem("Toggle All Defenses (On / Off)");
            toggleAllItem.Click += (_, _) => _shell?.ToggleMasterDefenseCommand.Execute(null);

            var toggleFwItem = new NativeMenuItem("Toggle OS Firewall Shield");
            toggleFwItem.Click += (_, _) => _shell?.SimpleHome.ToggleShieldCommand.Execute(null);

            var toggleDnsItem = new NativeMenuItem("Toggle Privacy DNS (DoH)");
            toggleDnsItem.Click += (_, _) => _shell?.SimpleHome.TogglePrivacyCommand.Execute(null);

            var viewMenu = new NativeMenu();
            var miniModeItem = new NativeMenuItem("Mini Mode");
            miniModeItem.Click += (_, _) => { _shell?.SwitchToMiniModeCommand.Execute(null); ShowWindow(); };
            var simpleModeItem = new NativeMenuItem("Simple Mode");
            simpleModeItem.Click += (_, _) => { _shell?.SwitchToSimpleModeCommand.Execute(null); ShowWindow(); };
            var advancedModeItem = new NativeMenuItem("Advanced Mode");
            advancedModeItem.Click += (_, _) => { _shell?.SwitchToAdvancedModeCommand.Execute(null); ShowWindow(); };
            viewMenu.Add(miniModeItem);
            viewMenu.Add(simpleModeItem);
            viewMenu.Add(advancedModeItem);
            var viewItem = new NativeMenuItem("View Mode") { Menu = viewMenu };

            var enterpriseItem = new NativeMenuItem("Enterprise & Fleet Console");
            enterpriseItem.Click += (_, _) =>
            {
                if (_shell is not null)
                {
                    _shell.SelectedPage = _shell.Enterprise;
                }
                ShowWindow();
            };

            var notificationsItem = new NativeMenuItem("Show problem notifications")
            {
                ToggleType = MenuItemToggleType.CheckBox,
                IsChecked = TraySettingsStore.Enabled,
            };
            notificationsItem.Click += (_, _) =>
                TraySettingsStore.SetEnabled(notificationsItem.IsChecked);

            var exitItem = new NativeMenuItem("Exit LockTier");
            exitItem.Click += (_, _) =>
            {
                _allowExit = true;
                desktop.Shutdown();
            };

            menu.Add(openItem);
            menu.Add(new NativeMenuItemSeparator());
            menu.Add(toggleAllItem);
            menu.Add(toggleFwItem);
            menu.Add(toggleDnsItem);
            menu.Add(new NativeMenuItemSeparator());
            menu.Add(viewItem);
            menu.Add(enterpriseItem);
            menu.Add(notificationsItem);
            menu.Add(new NativeMenuItemSeparator());
            menu.Add(exitItem);
            tray.Menu = menu;
            tray.Clicked += (_, _) => ShowWindow();

            // A TrayIcon that is not part of the application's TrayIcons collection is never
            // registered with the shell: it stays invisible without raising an error. Attaching it
            // last also guarantees the icon, tooltip and menu exist before the native icon shows.
            TrayIcon.SetIcons(this, new TrayIcons { tray });
            _tray = tray;
            _window?.ForceSyncWindowAndTrayIcon();
        }
#pragma warning disable CA1031 // A missing tray must not prevent the monitor from opening.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            _tray = null;
            try
            {
                var path = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "LockTier",
                    "tray-error.log");
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                File.AppendAllText(path, $"{DateTimeOffset.UtcNow:O} {exception}\n");
            }
            catch (Exception logException) when (logException is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    private void ReleaseSingleInstance()
    {
        SingleInstance?.Dispose();
        SingleInstance = null;
        _ownedFallbackInstance?.Dispose();
        _ownedFallbackInstance = null;
    }

    private void Cleanup()
    {
        _exiting = true;
        ReleaseSingleInstance();

        if (_tray is not null)
        {
            _tray.IsVisible = false;
            TrayIcon.SetIcons(this, null);
            _tray.Dispose();
            _tray = null;
        }

        _shell?.Dispose();
        _serviceHost?.Dispose();
        _moduleWindowHider?.Dispose();
        _moduleWindowHider = null;
        _storageMaintenance?.Dispose();
        _storageMaintenance = null;
    }
}
