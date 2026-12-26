// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using LockTier.Core;
using LockTier.Presentation;

namespace LockTier.Setup;

/// <summary>
/// Theme-aware Win32 + GDI+ setup window for LockTier. Zero heavy UI framework bloat while
/// providing auto-sizing layout, 4 clean install profiles (Full / Partial / Slim / Custom),
/// a dedicated Enterprise provisioning tab with live offline ECDSA P-256 key verification,
/// in-window "What's included" overlays, live progress, and clean self-exit.
/// </summary>
internal sealed class SetupNativeWindow : IDisposable
{
    private const string WindowClassName = "LockTierSetupModernWindow";
    private const int LogicalWidth = 820;

    private const uint WmCreate = 0x0001;
    private const uint WmDestroy = 0x0002;
    private const uint WmSize = 0x0005;
    private const uint WmPaint = 0x000F;
    private const uint WmClose = 0x0010;
    private const uint WmEraseBkgnd = 0x0014;
    private const uint WmSetFont = 0x0030;
    private const uint WmSetCursor = 0x0020;
    private const uint WmSetIcon = 0x0080;
    private const uint WmKeyDown = 0x0100;
    private const uint WmCommand = 0x0111;
    private const uint WmTimer = 0x0113;
    private const uint WmCtlColorEdit = 0x0133;
    private const uint WmCtlColorStatic = 0x0138;
    private const uint WmMouseMove = 0x0200;
    private const uint WmLButtonDown = 0x0201;
    private const uint WmLButtonUp = 0x0202;
    private const uint WmMouseLeave = 0x02A3;
    private const uint WmPrintClient = 0x0318;
    private const uint WmAppLog = 0x8001;
    private const uint WmAppDone = 0x8002;

    private const uint WsOverlapped = 0x00000000;
    private const uint WsCaption = 0x00C00000;
    private const uint WsSysMenu = 0x00080000;
    private const uint WsMinimizeBox = 0x00020000;
    private const uint WsChild = 0x40000000;
    private const uint WsVScroll = 0x00200000;
    private const uint WsTabStop = 0x00010000;
    private const uint EsMultiline = 0x0004;
    private const uint EsAutoVScroll = 0x0040;
    private const uint EsAutoHScroll = 0x0080;
    private const uint EsReadOnly = 0x0800;

    private const uint EmSetSel = 0x00B1;
    private const uint EmReplaceSel = 0x00C2;
    private const uint EmScrollCaret = 0x00B7;
    private const int EnChange = 0x0300;

    private const uint SwpNoZOrder = 0x0004;
    private const uint SwpNoActivate = 0x0010;

    private const uint MbOk = 0x00000000;
    private const uint MbYesNo = 0x00000004;
    private const uint MbYesNoCancel = 0x00000003;
    private const uint MbIconError = 0x00000010;
    private const uint MbIconQuestion = 0x00000020;
    private const uint MbIconWarning = 0x00000030;
    private const uint MbIconInformation = 0x00000040;
    private const int IdYes = 6;
    private const int IdNo = 7;

    private const int DwmwaUseImmersiveDarkMode = 20;
    private const int DwmwaWindowCornerPreference = 33;
    private const int DwmwaBorderColor = 34;
    private const int DwmwaCaptionColor = 35;
    private const uint SpiGetWorkArea = 0x0030;
    private const nuint AnimTimerId = 1;

    private const int IdScopeEdit = 201;
    private const int IdLogEdit = 202;
    private const int IdLicenseEdit = 203;

    private enum ViewMode
    {
        Configure,
        ProfileInfo,
        Scope,
        Progress,
    }

    private enum HitId
    {
        None = 0,
        TabPersonal,
        TabEnterprise,
        ScaleCompact,
        ScaleComfortable,
        ScaleLarge,
        CardFull,
        CardPartial,
        CardSlim,
        CardCustom,
        InfoFull,
        InfoPartial,
        InfoSlim,
        InfoCustom,
        InfoEnterprise,
        OptFirewallCheck,
        OptPrivacyCheck,
        OptDeviceShieldCheck,
        OptNeuralCheck,
        OptAutostartCheck,
        OptHooksCheck,
        OptBlackboxCheck,
        OptDkgCheck,
        AdvancedLegacyToggle,
        EntLoadLicenseBtn,
        EntClearLicenseBtn,
        EntLoadPolicyBtn,
        EntClearPolicyBtn,
        EntHardenedPresetCheck,
        EntStrictOfflineCheck,
        WriteScopeLink,
        BrowseInstallDirBtn,
        ShortcutCheck,
        LaunchCheck,
        AgreeRow,
        AutoShareRow,
        BackFromInfoBtn,
        SelectInfoProfileBtn,
        BackFromScopeBtn,
        OpenLockTierBtn,
        RepairBtn,
        UninstallBtn,
        ViewScopeBtn,
        BackAfterErrorBtn,
        InstallBtn,
        CloseBtn,
    }

    private sealed record HitZone(HitId Id, RECT Bounds, bool Enabled = true);

    private readonly SetupOptions _initialOptions;
    private readonly SetupThemePalette _palette;
    private readonly SetupGdiPlus _gdip = new();
    private readonly ConcurrentQueue<string> _logQueue = new();
    private readonly List<HitZone> _hitZones = [];
    private readonly Stopwatch _opClock = new();

    private WndProcDelegate? _wndProc;
    private nint _hwnd;
    private nint _hScopeEdit;
    private nint _hLogEdit;
    private nint _hLicenseEdit;
    private nint _brushEdit;
    private nint _editFont;
    private nint _logoImage;

    // GDI+ cached fonts & string formats
    private nint _gpTitle;
    private nint _gpSubtitle;
    private nint _gpSection;
    private nint _gpCardTitle;
    private nint _gpBodyBold;
    private nint _gpBody;
    private nint _gpSmall;
    private nint _gpBadge;
    private nint _gpMono;
    private nint _fmtNear;
    private nint _fmtNearCenter;
    private nint _fmtCenter;
    private nint _fmtFarCenter;

    // Backbuffer for flicker-free rendering
    private nint _backDc;
    private nint _backBitmap;
    private nint _backOldBitmap;
    private int _backWidth;
    private int _backHeight;

    private double _dpiScale = 1.0;
    private double _userScale = 1.15; // Default Comfortable so setup text is clearly readable
    private double _scale = 1.15;
    private ViewMode _mode = ViewMode.Configure;
    private bool _enterpriseTabActive;
    private SetupInstallMode _personalMode = SetupInstallMode.Complete;
    private SetupInstallMode _infoProfileMode = SetupInstallMode.Complete;

    // Custom component toggles
    private bool _optFirewallShield;
    private bool _optPrivacyShield;
    private bool _optDeviceShield;
    private bool _optNeuralGuard;
    private bool _optAutostartAndFeed;
    private bool _optBlackbox;
    private bool _optDkg;
    private bool _optAgentHooks;
    private bool _showAdvancedLegacy;

    // Enterprise provisioning state
    private string _enterpriseLicenseKey = string.Empty;
    private string? _enterpriseLicenseFileName;
    private LockTierLicenseInfo? _enterpriseLicenseVerification;
    private string? _enterprisePolicyPath;
    private bool _entHardenedPreset = true;
    private bool _entStrictOffline;
    private bool _suppressLicenseTextEvent;

    // Common install toggles & operation state
    private string _installDir;
    private bool _createShortcut;
    private bool _startAfterInstall;
    private bool _acceptRisk;
    private bool _allowManualThreatSharing;
    private bool _enableAutomaticThreatSharing;
    private bool _installing;
    private bool _lastOperationWasUninstall;
    private bool _lastOperationWasRepair;
    private ExistingInstallationInfo _existing = new(false, null, null, null);
    private SetupInstallResult? _installResult;
    private string _currentStepText = "Preparing installation...";
    private readonly string _appVersionText;
    private HitId _hoverId = HitId.None;
    private HitId _pressedId = HitId.None;
    private bool _trackingMouse;
    private int _animPhase;
    private int _clientW;
    private int _clientH;

    public SetupNativeWindow(SetupOptions options)
    {
        _initialOptions = options;
        _palette = SetupThemePalette.LoadCurrent();

        var effectiveMode = options.EffectiveMode;
        _enterpriseTabActive = effectiveMode == SetupInstallMode.Enterprise ||
                               !string.IsNullOrWhiteSpace(options.InlineLicenseKey) ||
                               !string.IsNullOrWhiteSpace(options.LicenseFilePath) ||
                               !string.IsNullOrWhiteSpace(options.PolicyFilePath);
        _personalMode = effectiveMode == SetupInstallMode.Enterprise ? SetupInstallMode.Complete : effectiveMode;

        _optFirewallShield = options.EffectiveFirewallShield;
        _optPrivacyShield = options.EffectivePrivacyShield;
        _optDeviceShield = options.EffectiveDeviceShield;
        _optNeuralGuard = options.EffectiveNeuralGuard;
        _optAutostartAndFeed = options.EffectiveAutostartAndFeed;
        _optBlackbox = options.EffectiveInstallBlackbox;
        _optDkg = options.EffectiveInstallDkg;
        _optAgentHooks = options.EffectiveInstallAgentHooks;
        _installDir = options.InstallDir;
        _createShortcut = options.CreateShortcut;
        _startAfterInstall = options.StartAfterInstall;
        _acceptRisk = options.AcceptRisk;
        _allowManualThreatSharing = options.AllowManualThreatSharing;
        _enableAutomaticThreatSharing = options.EnableAutomaticThreatSharing;
        _entHardenedPreset = options.ApplyEnterpriseHardenedPreset;
        _entStrictOffline = options.ForceStrictOfflinePreset;
        _enterprisePolicyPath = options.PolicyFilePath;

        if (!string.IsNullOrWhiteSpace(options.InlineLicenseKey))
        {
            _enterpriseLicenseKey = options.InlineLicenseKey.Trim();
            _enterpriseLicenseVerification = LockTierLicenseVerifier.Verify(_enterpriseLicenseKey);
        }
        else if (!string.IsNullOrWhiteSpace(options.LicenseFilePath) && File.Exists(options.LicenseFilePath))
        {
            try
            {
                _enterpriseLicenseKey = File.ReadAllText(options.LicenseFilePath, Encoding.UTF8).Trim();
                _enterpriseLicenseFileName = Path.GetFileName(options.LicenseFilePath);
                _enterpriseLicenseVerification = LockTierLicenseVerifier.Verify(_enterpriseLicenseKey);
            }
            catch
            {
            }
        }

        _appVersionText = ReadSetupVersion();
    }

    private SetupInstallMode ActiveInstallMode => _enterpriseTabActive ? SetupInstallMode.Enterprise : _personalMode;

    private bool HasInvalidEnterpriseKey =>
        _enterpriseTabActive &&
        !string.IsNullOrWhiteSpace(_enterpriseLicenseKey) &&
        _enterpriseLicenseVerification is { IsValid: false };

    public int Run()
    {
        NativeMethods.InitCommonControlsEx(new INITCOMMONCONTROLSEX
        {
            dwSize = (uint)Marshal.SizeOf<INITCOMMONCONTROLSEX>(),
            dwICC = 0x00004000,
        });

        _brushEdit = NativeMethods.CreateSolidBrush(_palette.EditBgGdi);
        _logoImage = _gdip.LoadEmbeddedLogo();

        _wndProc = WindowProc;
        nint hInstance = NativeMethods.GetModuleHandle(null);
        nint hIcon = NativeMethods.LoadIcon(hInstance, new nint(32512));

        var wc = new WNDCLASSEXW
        {
            cbSize = (uint)Marshal.SizeOf<WNDCLASSEXW>(),
            lpfnWndProc = Marshal.GetFunctionPointerForDelegate(_wndProc),
            hInstance = hInstance,
            hIcon = hIcon,
            hIconSm = hIcon,
            hCursor = NativeMethods.LoadCursor(nint.Zero, 32512),
            hbrBackground = nint.Zero,
            lpszClassName = WindowClassName,
        };

        if (NativeMethods.RegisterClassEx(ref wc) == 0)
        {
            return 1;
        }

        uint sysDpi = NativeMethods.GetDpiForSystem();
        _dpiScale = Math.Max(1.0, sysDpi / 96.0);
        _scale = _dpiScale * _userScale;
        RefreshExistingState();

        var (outerW, outerH) = ComputeOuterWindowSize();
        NativeMethods.SystemParametersInfo(SpiGetWorkArea, 0, out RECT workArea, 0);
        int x = workArea.Left + Math.Max(0, (workArea.Right - workArea.Left - outerW) / 2);
        int y = workArea.Top + Math.Max(0, (workArea.Bottom - workArea.Top - outerH) / 2);

        _hwnd = NativeMethods.CreateWindowEx(
            0,
            WindowClassName,
            "LockTier Setup",
            WsOverlapped | WsCaption | WsSysMenu | WsMinimizeBox,
            x,
            y,
            outerW,
            outerH,
            nint.Zero,
            nint.Zero,
            hInstance,
            nint.Zero);

        if (_hwnd == nint.Zero)
        {
            return 1;
        }

        if (hIcon != nint.Zero)
        {
            _ = NativeMethods.SendMessage(_hwnd, WmSetIcon, 1, hIcon);
            _ = NativeMethods.SendMessage(_hwnd, WmSetIcon, 0, hIcon);
        }

        ApplyDwmStyling();
        ResizeToFitContent(recenter: true);
        _ = NativeMethods.ShowWindow(_hwnd, 5 /* SW_SHOW */);
        _ = NativeMethods.UpdateWindow(_hwnd);

        MSG msg = default;
        while (NativeMethods.GetMessage(out msg, nint.Zero, 0, 0) > 0)
        {
            _ = NativeMethods.TranslateMessage(in msg);
            _ = NativeMethods.DispatchMessage(in msg);
        }

        return (int)msg.wParam;
    }

    public void Dispose()
    {
        ReleaseBackBuffer();
        SetupGdiPlus.DisposeFont(ref _gpTitle);
        SetupGdiPlus.DisposeFont(ref _gpSubtitle);
        SetupGdiPlus.DisposeFont(ref _gpSection);
        SetupGdiPlus.DisposeFont(ref _gpCardTitle);
        SetupGdiPlus.DisposeFont(ref _gpBodyBold);
        SetupGdiPlus.DisposeFont(ref _gpBody);
        SetupGdiPlus.DisposeFont(ref _gpSmall);
        SetupGdiPlus.DisposeFont(ref _gpBadge);
        SetupGdiPlus.DisposeFont(ref _gpMono);
        SetupGdiPlus.DisposeFormat(ref _fmtNear);
        SetupGdiPlus.DisposeFormat(ref _fmtNearCenter);
        SetupGdiPlus.DisposeFormat(ref _fmtCenter);
        SetupGdiPlus.DisposeFormat(ref _fmtFarCenter);
        SetupGdiPlus.DisposeImage(ref _logoImage);
        DeleteGdiObject(ref _brushEdit);
        DeleteGdiObject(ref _editFont);
        _gdip.Dispose();
    }

    private int ComputeDesiredClientLogicalHeight()
    {
        if (_mode is ViewMode.Progress or ViewMode.Scope or ViewMode.ProfileInfo)
        {
            return 568;
        }

        int updateBanner = _existing.Exists ? 40 : 0;
        if (_enterpriseTabActive)
        {
            return 572 + updateBanner;
        }

        // Personal & Dev: 2x2 profile cards + compact path/agree + footer
        int h = 562 + updateBanner;
        if (_personalMode == SetupInstallMode.Optional)
        {
            bool showLegacy = _showAdvancedLegacy || _optBlackbox || _optDkg;
            h += 126 + (showLegacy ? 64 : 28);
            if (_optBlackbox)
            {
                h += 22;
            }
        }

        return h;
    }

    private (int OuterW, int OuterH) ComputeOuterWindowSize()
    {
        var rect = new RECT
        {
            Left = 0,
            Top = 0,
            Right = S(LogicalWidth),
            Bottom = S(ComputeDesiredClientLogicalHeight()),
        };
        _ = NativeMethods.AdjustWindowRectEx(ref rect, WsOverlapped | WsCaption | WsSysMenu | WsMinimizeBox, false, 0);

        NativeMethods.SystemParametersInfo(SpiGetWorkArea, 0, out RECT workArea, 0);
        int maxW = Math.Max(660, workArea.Right - workArea.Left - 24);
        int maxH = Math.Max(520, workArea.Bottom - workArea.Top - 24);

        int outerW = Math.Min(rect.Right - rect.Left, maxW);
        int outerH = Math.Min(rect.Bottom - rect.Top, maxH);
        return (outerW, outerH);
    }

    private void ResizeToFitContent(bool recenter = false)
    {
        if (_hwnd == nint.Zero)
        {
            return;
        }

        var (outerW, outerH) = ComputeOuterWindowSize();
        NativeMethods.SystemParametersInfo(SpiGetWorkArea, 0, out RECT workArea, 0);

        int x, y;
        if (recenter || !NativeMethods.GetWindowRect(_hwnd, out RECT cur))
        {
            x = workArea.Left + Math.Max(0, (workArea.Right - workArea.Left - outerW) / 2);
            y = workArea.Top + Math.Max(0, (workArea.Bottom - workArea.Top - outerH) / 2);
        }
        else
        {
            int centerX = (cur.Left + cur.Right) / 2;
            x = Math.Clamp(centerX - (outerW / 2), workArea.Left + 8, Math.Max(workArea.Left + 8, workArea.Right - outerW - 8));
            y = Math.Clamp(cur.Top, workArea.Top + 8, Math.Max(workArea.Top + 8, workArea.Bottom - outerH - 8));
        }

        _ = NativeMethods.SetWindowPos(_hwnd, nint.Zero, x, y, outerW, outerH, SwpNoZOrder | SwpNoActivate);
        UpdateClientSize();
        PositionChildEditors();
        InvalidateWindow();
    }

    private void ApplyDwmStyling()
    {
        int dark = _palette.IsDark ? 1 : 0;
        _ = NativeMethods.DwmSetWindowAttribute(_hwnd, DwmwaUseImmersiveDarkMode, ref dark, sizeof(int));

        int corner = 2; // DWMWCP_ROUND
        _ = NativeMethods.DwmSetWindowAttribute(_hwnd, DwmwaWindowCornerPreference, ref corner, sizeof(int));

        int captionColor = _palette.DwmCaptionGdi;
        _ = NativeMethods.DwmSetWindowAttribute(_hwnd, DwmwaCaptionColor, ref captionColor, sizeof(int));

        int borderColor = _palette.DwmBorderGdi;
        _ = NativeMethods.DwmSetWindowAttribute(_hwnd, DwmwaBorderColor, ref borderColor, sizeof(int));
    }

    private nint WindowProc(nint hwnd, uint msg, nint wParam, nint lParam)
    {
        switch (msg)
        {
            case WmCreate:
                _hwnd = hwnd;
                CreateResources();
                CreateChildEditors();
                RefreshExistingState();
                SyncChildVisibility();
                return nint.Zero;

            case WmSize:
                UpdateClientSize();
                PositionChildEditors();
                return nint.Zero;

            case WmEraseBkgnd:
                return 1;

            case WmPaint:
                RenderPaint(hwnd);
                return nint.Zero;

            case WmPrintClient:
                RenderToDc(wParam);
                return nint.Zero;

            case WmCommand:
                int ctrlId = (int)(wParam & 0xFFFF);
                int notifyCode = (int)((wParam >> 16) & 0xFFFF);
                if (ctrlId == IdLicenseEdit && notifyCode == EnChange && !_suppressLicenseTextEvent)
                {
                    ReadAndVerifyLicenseEdit();
                }
                return nint.Zero;

            case WmCtlColorEdit:
            case WmCtlColorStatic:
                if (lParam == _hLogEdit || lParam == _hScopeEdit || lParam == _hLicenseEdit)
                {
                    _ = NativeMethods.SetTextColor(wParam, _palette.EditTextGdi);
                    _ = NativeMethods.SetBkColor(wParam, _palette.EditBgGdi);
                    return _brushEdit;
                }
                return NativeMethods.DefWindowProc(hwnd, msg, wParam, lParam);

            case WmMouseMove:
                HandleMouseMove(lParam);
                return nint.Zero;

            case WmMouseLeave:
                _trackingMouse = false;
                if (_hoverId != HitId.None || _pressedId != HitId.None)
                {
                    _hoverId = HitId.None;
                    _pressedId = HitId.None;
                    InvalidateWindow();
                }
                return nint.Zero;

            case WmLButtonDown:
                HandleLButtonDown(lParam);
                return nint.Zero;

            case WmLButtonUp:
                HandleLButtonUp(lParam);
                return nint.Zero;

            case WmSetCursor:
                if ((int)(lParam & 0xFFFF) == 1 && _hoverId != HitId.None)
                {
                    _ = NativeMethods.SetCursor(NativeMethods.LoadCursor(nint.Zero, 32649 /* IDC_HAND */));
                    return 1;
                }
                return NativeMethods.DefWindowProc(hwnd, msg, wParam, lParam);

            case WmKeyDown:
                HandleKeyDown((int)wParam);
                return nint.Zero;

            case WmTimer:
                if ((nuint)wParam == AnimTimerId && _installing)
                {
                    _animPhase = (_animPhase + 7) % 1000;
                    InvalidateWindow();
                }
                return nint.Zero;

            case WmAppLog:
                DrainLogQueue();
                return nint.Zero;

            case WmAppDone:
                FinishOperation();
                return nint.Zero;

            case WmClose:
                if (_installing)
                {
                    return nint.Zero;
                }
                _ = NativeMethods.DestroyWindow(hwnd);
                return nint.Zero;

            case WmDestroy:
                _ = NativeMethods.KillTimer(hwnd, AnimTimerId);
                NativeMethods.PostQuitMessage(0);
                return nint.Zero;

            default:
                return NativeMethods.DefWindowProc(hwnd, msg, wParam, lParam);
        }
    }

    private void RebuildFontsForScale()
    {
        SetupGdiPlus.DisposeFont(ref _gpTitle);
        SetupGdiPlus.DisposeFont(ref _gpSubtitle);
        SetupGdiPlus.DisposeFont(ref _gpSection);
        SetupGdiPlus.DisposeFont(ref _gpCardTitle);
        SetupGdiPlus.DisposeFont(ref _gpBodyBold);
        SetupGdiPlus.DisposeFont(ref _gpBody);
        SetupGdiPlus.DisposeFont(ref _gpSmall);
        SetupGdiPlus.DisposeFont(ref _gpBadge);
        SetupGdiPlus.DisposeFont(ref _gpMono);
        DeleteGdiObject(ref _editFont);

        _editFont = NativeMethods.CreateFont(
            -S(11), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, "Consolas");
        _gpTitle = SetupGdiPlus.CreateFont("Segoe UI", S(18.5f), SetupGdiPlus.FontStyleBold);
        _gpSubtitle = SetupGdiPlus.CreateFont("Segoe UI", S(11f));
        _gpSection = SetupGdiPlus.CreateFont("Segoe UI", S(9.5f), SetupGdiPlus.FontStyleBold);
        _gpCardTitle = SetupGdiPlus.CreateFont("Segoe UI", S(14f), SetupGdiPlus.FontStyleBold);
        _gpBodyBold = SetupGdiPlus.CreateFont("Segoe UI", S(11.5f), SetupGdiPlus.FontStyleBold);
        _gpBody = SetupGdiPlus.CreateFont("Segoe UI", S(11.5f));
        _gpSmall = SetupGdiPlus.CreateFont("Segoe UI", S(10.5f));
        _gpBadge = SetupGdiPlus.CreateFont("Segoe UI", S(9f), SetupGdiPlus.FontStyleBold);
        _gpMono = SetupGdiPlus.CreateFont("Consolas", S(10.5f));

        if (_hScopeEdit != nint.Zero) _ = NativeMethods.SendMessage(_hScopeEdit, WmSetFont, _editFont, 1);
        if (_hLogEdit != nint.Zero) _ = NativeMethods.SendMessage(_hLogEdit, WmSetFont, _editFont, 1);
        if (_hLicenseEdit != nint.Zero) _ = NativeMethods.SendMessage(_hLicenseEdit, WmSetFont, _editFont, 1);
    }

    private void ApplyUserScale(double userScale)
    {
        if (Math.Abs(_userScale - userScale) < 0.001)
        {
            return;
        }

        _userScale = userScale;
        _scale = _dpiScale * _userScale;
        RebuildFontsForScale();
        ResizeToFitContent(recenter: false);
    }

    private void CreateResources()
    {
        UpdateClientSize();
        _editFont = NativeMethods.CreateFont(
            -S(11), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, "Consolas");

        _gpTitle = SetupGdiPlus.CreateFont("Segoe UI", S(18.5f), SetupGdiPlus.FontStyleBold);
        _gpSubtitle = SetupGdiPlus.CreateFont("Segoe UI", S(11f));
        _gpSection = SetupGdiPlus.CreateFont("Segoe UI", S(9.5f), SetupGdiPlus.FontStyleBold);
        _gpCardTitle = SetupGdiPlus.CreateFont("Segoe UI", S(14f), SetupGdiPlus.FontStyleBold);
        _gpBodyBold = SetupGdiPlus.CreateFont("Segoe UI", S(11.5f), SetupGdiPlus.FontStyleBold);
        _gpBody = SetupGdiPlus.CreateFont("Segoe UI", S(11.5f));
        _gpSmall = SetupGdiPlus.CreateFont("Segoe UI", S(10.5f));
        _gpBadge = SetupGdiPlus.CreateFont("Segoe UI", S(9f), SetupGdiPlus.FontStyleBold);
        _gpMono = SetupGdiPlus.CreateFont("Consolas", S(10.5f));

        _fmtNear = SetupGdiPlus.CreateStringFormat(SetupGdiPlus.AlignNear, SetupGdiPlus.AlignNear);
        _fmtNearCenter = SetupGdiPlus.CreateStringFormat(SetupGdiPlus.AlignNear, SetupGdiPlus.AlignCenter, noWrap: true);
        _fmtCenter = SetupGdiPlus.CreateStringFormat(SetupGdiPlus.AlignCenter, SetupGdiPlus.AlignCenter, noWrap: true);
        _fmtFarCenter = SetupGdiPlus.CreateStringFormat(SetupGdiPlus.AlignFar, SetupGdiPlus.AlignCenter, noWrap: true);
    }

    private void CreateChildEditors()
    {
        _hScopeEdit = NativeMethods.CreateWindowEx(
            0, "EDIT", WriteScopeText,
            WsChild | WsVScroll | EsMultiline | EsReadOnly | EsAutoVScroll,
            0, 0, 100, 100, _hwnd, IdScopeEdit, nint.Zero, nint.Zero);
        _ = NativeMethods.SendMessage(_hScopeEdit, WmSetFont, _editFont, 1);
        TryApplyDarkScrollbar(_hScopeEdit);

        _hLogEdit = NativeMethods.CreateWindowEx(
            0, "EDIT", "",
            WsChild | WsVScroll | EsMultiline | EsReadOnly | EsAutoVScroll,
            0, 0, 100, 100, _hwnd, IdLogEdit, nint.Zero, nint.Zero);
        _ = NativeMethods.SendMessage(_hLogEdit, WmSetFont, _editFont, 1);
        TryApplyDarkScrollbar(_hLogEdit);

        _hLicenseEdit = NativeMethods.CreateWindowEx(
            0, "EDIT", _enterpriseLicenseKey,
            WsChild | WsTabStop | EsAutoHScroll,
            0, 0, 100, 26, _hwnd, IdLicenseEdit, nint.Zero, nint.Zero);
        _ = NativeMethods.SendMessage(_hLicenseEdit, WmSetFont, _editFont, 1);

        PositionChildEditors();
    }

    private void UpdateClientSize()
    {
        _ = NativeMethods.GetClientRect(_hwnd, out RECT client);
        _clientW = Math.Max(S(640), client.Right - client.Left);
        _clientH = Math.Max(S(460), client.Bottom - client.Top);
    }

    private void PositionChildEditors()
    {
        int pad = S(26);
        int innerW = _clientW - (pad * 2);
        int footerTop = _clientH - S(66);

        if (_hScopeEdit != nint.Zero)
        {
            int sx = pad + S(14);
            int sy = S(148);
            int sw = innerW - S(28);
            int sh = Math.Max(S(140), footerTop - sy - S(20));
            _ = NativeMethods.MoveWindow(_hScopeEdit, sx, sy, sw, sh, true);
        }

        if (_hLogEdit != nint.Zero)
        {
            int lx = pad + S(14);
            int ly = S(234);
            int lw = innerW - S(28);
            int lh = Math.Max(S(140), footerTop - ly - S(20));
            _ = NativeMethods.MoveWindow(_hLogEdit, lx, ly, lw, lh, true);
        }

        if (_hLicenseEdit != nint.Zero)
        {
            int bannerOffset = _existing.Exists ? S(40) : 0;
            int ex = pad + S(16) + S(6);
            int ey = S(96) + bannerOffset + S(54) + S(5);
            int ew = innerW - S(32) - S(196) - S(12);
            int eh = S(22);
            _ = NativeMethods.MoveWindow(_hLicenseEdit, ex, ey, Math.Max(S(180), ew), eh, true);
        }
    }

    private void SyncChildVisibility()
    {
        _ = NativeMethods.ShowWindow(_hScopeEdit, _mode == ViewMode.Scope ? 5 : 0);
        _ = NativeMethods.ShowWindow(_hLogEdit, _mode == ViewMode.Progress ? 5 : 0);
        _ = NativeMethods.ShowWindow(_hLicenseEdit, _mode == ViewMode.Configure && _enterpriseTabActive ? 5 : 0);
    }

    private void RefreshExistingState()
    {
        _existing = SetupInstaller.DetectExistingInstallation(_installDir);
    }

    private void ReadAndVerifyLicenseEdit()
    {
        if (_hLicenseEdit == nint.Zero) return;
        int len = NativeMethods.GetWindowTextLength(_hLicenseEdit);
        if (len <= 0)
        {
            _enterpriseLicenseKey = string.Empty;
            _enterpriseLicenseFileName = null;
            _enterpriseLicenseVerification = null;
            InvalidateWindow();
            return;
        }

        var buffer = new char[Math.Min(len + 2, 16384)];
        int copied = NativeMethods.GetWindowText(_hLicenseEdit, buffer, buffer.Length);
        _enterpriseLicenseKey = copied > 0 ? new string(buffer, 0, copied).Trim() : string.Empty;
        _enterpriseLicenseVerification = string.IsNullOrWhiteSpace(_enterpriseLicenseKey)
            ? null
            : LockTierLicenseVerifier.Verify(_enterpriseLicenseKey);
        InvalidateWindow();
    }

    private void SetLicenseEditText(string key, string? fileName)
    {
        _enterpriseLicenseKey = key.Trim();
        _enterpriseLicenseFileName = fileName;
        _enterpriseLicenseVerification = string.IsNullOrWhiteSpace(_enterpriseLicenseKey)
            ? null
            : LockTierLicenseVerifier.Verify(_enterpriseLicenseKey);
        _suppressLicenseTextEvent = true;
        try
        {
            if (_hLicenseEdit != nint.Zero)
            {
                _ = NativeMethods.SetWindowText(_hLicenseEdit, _enterpriseLicenseKey);
            }
        }
        finally
        {
            _suppressLicenseTextEvent = false;
        }

        InvalidateWindow();
    }

    private void RenderPaint(nint hwnd)
    {
        nint hdc = NativeMethods.BeginPaint(hwnd, out PAINTSTRUCT ps);
        try
        {
            RenderToDc(hdc);
        }
        finally
        {
            _ = NativeMethods.EndPaint(hwnd, ref ps);
        }
    }

    private void RenderToDc(nint hdc)
    {
        EnsureBackBuffer(_clientW, _clientH);
        nint g = SetupGdiPlus.CreateGraphics(_backDc);
        try
        {
            _hitZones.Clear();
            DrawScene(g);
        }
        finally
        {
            SetupGdiPlus.DisposeGraphics(g);
        }

        _ = NativeMethods.BitBlt(hdc, 0, 0, _clientW, _clientH, _backDc, 0, 0, 0x00CC0020 /* SRCCOPY */);
    }

    private void EnsureBackBuffer(int width, int height)
    {
        if (_backDc != nint.Zero && _backWidth == width && _backHeight == height)
        {
            return;
        }

        ReleaseBackBuffer();
        nint screenDc = NativeMethods.GetDC(_hwnd);
        try
        {
            _backDc = NativeMethods.CreateCompatibleDC(screenDc);
            _backBitmap = NativeMethods.CreateCompatibleBitmap(screenDc, width, height);
            _backOldBitmap = NativeMethods.SelectObject(_backDc, _backBitmap);
        }
        finally
        {
            _ = NativeMethods.ReleaseDC(_hwnd, screenDc);
        }

        _backWidth = width;
        _backHeight = height;
    }

    private void ReleaseBackBuffer()
    {
        if (_backDc != nint.Zero)
        {
            if (_backOldBitmap != nint.Zero)
            {
                _ = NativeMethods.SelectObject(_backDc, _backOldBitmap);
                _backOldBitmap = nint.Zero;
            }
            if (_backBitmap != nint.Zero)
            {
                _ = NativeMethods.DeleteObject(_backBitmap);
                _backBitmap = nint.Zero;
            }
            _ = NativeMethods.DeleteDC(_backDc);
            _backDc = nint.Zero;
        }

        _backWidth = 0;
        _backHeight = 0;
    }

    private void DrawScene(nint g)
    {
        int w = _clientW;
        int h = _clientH;
        int pad = S(26);
        int innerW = w - (pad * 2);
        int footerTop = h - S(66);

        // Background canvas matching active LockTier theme
        SetupGdiPlus.FillRectGradient(g, 0, 0, w, h, _palette.BgTop, _palette.BgBottom);

        // Sleek Hero Header (84 px)
        int headerH = S(84);
        SetupGdiPlus.FillRectGradient(g, 0, 0, w, headerH, _palette.HeaderTop, _palette.HeaderBottom);
        SetupGdiPlus.DrawLine(g, 0, headerH, w, headerH, _palette.Border, 1f);

        int logoSize = S(42);
        int logoX = pad;
        int logoY = (headerH - logoSize) / 2;
        uint logoBadgeBg = _palette.IsDark ? _palette.Surface : SetupGdiPlus.Rgb(28, 35, 48);
        uint logoBadgeBorder = _palette.IsDark ? _palette.BorderStrong : SetupGdiPlus.Rgb(58, 70, 89);
        SetupGdiPlus.FillRoundedRect(g, logoX - S(4), logoY - S(4), logoSize + S(8), logoSize + S(8), S(8), logoBadgeBg);
        SetupGdiPlus.DrawRoundedRect(g, logoX - S(4), logoY - S(4), logoSize + S(8), logoSize + S(8), S(8), logoBadgeBorder, 1f);
        SetupGdiPlus.DrawImage(g, _logoImage, logoX, logoY, logoSize, logoSize);

        int titleX = logoX + logoSize + S(16);
        int titleY = S(17);
        SetupGdiPlus.DrawText(g, "LockTier Setup", _gpTitle, titleX, titleY, S(165), S(26), _palette.TextPrimary, _fmtNearCenter);

        string pillText = _existing.Exists
            ? $"UPDATE · v{_appVersionText}"
            : $"INSTALL · v{_appVersionText}";
        int pillX = titleX + S(148);
        int pillW = _existing.Exists ? S(118) : S(116);
        DrawPillBadge(g, pillX, titleY + S(3), pillW, S(20), pillText, _palette.PillFill, _palette.PillBorder, _palette.PillText);

        // Header right: Text scale (Compact | Comfortable | Large) + Personal & Dev | Enterprise switcher
        int segW = S(224);
        int segX = w - pad - segW;
        int rightReserve = segW + S(14);
        DrawTextScaleSwitcher(g, segX, S(10), segW, S(24));
        if (_mode == ViewMode.Configure)
        {
            DrawTopModeSwitcher(g, segX, S(42), segW, S(30));
        }

        string subtitle = _mode switch
        {
            ViewMode.Progress => _installing
                ? "Please wait while LockTier Setup completes the requested steps."
                : _installResult is { Success: true }
                    ? "Operation completed."
                    : "Review the status and installation log below.",
            ViewMode.ProfileInfo => $"Profile details — {SetupProfileCatalog.Get(_infoProfileMode).Name}",
            ViewMode.Scope => "Files, services, and registry keys written by LockTier Setup.",
            _ => _enterpriseTabActive
                ? "Automated Enterprise provisioning — offline ECDSA P-256 license & MDM policy."
                : "Local-first firewall, Privacy DNS, Guard, Device Shield & LockTier Neural AI.",
        };
        SetupGdiPlus.DrawText(
            g, subtitle, _gpSubtitle, titleX, titleY + S(29),
            Math.Max(S(160), w - titleX - pad - rightReserve), S(20),
            _palette.TextSecondary, _fmtNearCenter);

        switch (_mode)
        {
            case ViewMode.Configure:
                DrawConfigureBody(g, pad, innerW, footerTop);
                break;

            case ViewMode.ProfileInfo:
                DrawProfileInfoBody(g, pad, innerW, footerTop);
                break;

            case ViewMode.Scope:
                DrawScopeBody(g, pad, innerW, footerTop);
                break;

            case ViewMode.Progress:
                DrawProgressBody(g, pad, innerW, footerTop);
                break;
        }

        DrawFooter(g, pad, innerW, footerTop, h);
    }

    private void DrawTextScaleSwitcher(nint g, int x, int y, int w, int h)
    {
        SetupGdiPlus.FillRoundedRect(g, x, y, w, h, S(5), _palette.FooterBg);
        SetupGdiPlus.DrawRoundedRect(g, x, y, w, h, S(5), _palette.BorderStrong, 1f);

        int inset = S(2);
        int innerW = w - (inset * 2);
        int w1 = innerW * 31 / 100;
        int w2 = innerW * 41 / 100;
        int w3 = innerW - w1 - w2;

        var r1 = new RECT { Left = x + inset, Top = y + inset, Right = x + inset + w1, Bottom = y + h - inset };
        var r2 = new RECT { Left = r1.Right, Top = y + inset, Right = r1.Right + w2, Bottom = y + h - inset };
        var r3 = new RECT { Left = r2.Right, Top = y + inset, Right = r2.Right + w3, Bottom = y + h - inset };

        DrawSegmentTab(g, HitId.ScaleCompact, r1, "Compact", _userScale < 1.05);
        DrawSegmentTab(g, HitId.ScaleComfortable, r2, "Comfortable", _userScale >= 1.05 && _userScale < 1.22);
        DrawSegmentTab(g, HitId.ScaleLarge, r3, "Large", _userScale >= 1.22);
    }

    private void DrawTopModeSwitcher(nint g, int x, int y, int w, int h)
    {
        SetupGdiPlus.FillRoundedRect(g, x, y, w, h, S(6), _palette.FooterBg);
        SetupGdiPlus.DrawRoundedRect(g, x, y, w, h, S(6), _palette.BorderStrong, 1f);

        int inset = S(3);
        int leftW = (w - (inset * 2)) * 58 / 100;
        int rightW = (w - (inset * 2)) - leftW;

        var personalRect = new RECT { Left = x + inset, Top = y + inset, Right = x + inset + leftW, Bottom = y + h - inset };
        var entRect = new RECT { Left = personalRect.Right, Top = y + inset, Right = x + inset + leftW + rightW, Bottom = y + h - inset };

        DrawSegmentTab(g, HitId.TabPersonal, personalRect, "Personal & Dev", !_enterpriseTabActive);
        DrawSegmentTab(g, HitId.TabEnterprise, entRect, "Enterprise", _enterpriseTabActive);
    }

    private void DrawSegmentTab(nint g, HitId id, RECT r, string label, bool active)
    {
        int w = r.Right - r.Left;
        int h = r.Bottom - r.Top;
        bool hover = _hoverId == id;
        if (active)
        {
            SetupGdiPlus.FillRoundedRect(g, r.Left, r.Top, w, h, S(4), _palette.Accent);
            SetupGdiPlus.DrawText(g, label, _gpBadge, r.Left, r.Top, w, h, _palette.AccentContrast, _fmtCenter);
        }
        else
        {
            if (hover)
            {
                SetupGdiPlus.FillRoundedRect(g, r.Left, r.Top, w, h, S(4), _palette.SurfaceHover);
            }
            SetupGdiPlus.DrawText(g, label, _gpBadge, r.Left, r.Top, w, h, hover ? _palette.TextPrimary : _palette.TextSecondary, _fmtCenter);
        }

        _hitZones.Add(new HitZone(id, r));
    }

    private void DrawConfigureBody(nint g, int pad, int innerW, int footerTop)
    {
        int y = S(96);

        // Clean Update / Clean-Refresh info banner (only when updating existing installation)
        if (_existing.Exists)
        {
            int bannerH = S(32);
            SetupGdiPlus.FillRoundedRect(g, pad, y, innerW, bannerH, S(6), _palette.Surface);
            SetupGdiPlus.DrawRoundedRect(g, pad, y, innerW, bannerH, S(6), _palette.BorderStrong, 1f);
            SetupGdiPlus.FillRoundedRect(g, pad + S(4), y + S(6), S(3), bannerH - S(12), S(1.5f), _palette.Accent);
            string updateMsg = $"Updating LockTier v{_existing.Version ?? "installed"} → v{_appVersionText} · Obsolete binaries are replaced cleanly; history, rules, quarantine & settings are preserved.";
            SetupGdiPlus.DrawText(g, updateMsg, _gpSmall, pad + S(16), y, innerW - S(28), bannerH, _palette.TextSecondary, _fmtNearCenter);
            y += bannerH + S(8);
        }

        if (_enterpriseTabActive)
        {
            DrawEnterpriseTabBody(g, pad, innerW, y, footerTop);
            return;
        }

        // Personal & Dev: 2x2 profile cards
        SetupGdiPlus.DrawText(g, "SELECT PROTECTION PROFILE", _gpSection, pad, y, innerW, S(16), _palette.TextMuted, _fmtNearCenter);
        y += S(20);

        int gap = S(10);
        int cardW = (innerW - gap) / 2;
        int cardH = S(118);

        var fullRect = new RECT { Left = pad, Top = y, Right = pad + cardW, Bottom = y + cardH };
        var partialRect = new RECT { Left = pad + cardW + gap, Top = y, Right = pad + innerW, Bottom = y + cardH };
        int row2Y = y + cardH + gap;
        var slimRect = new RECT { Left = pad, Top = row2Y, Right = pad + cardW, Bottom = row2Y + cardH };
        var customRect = new RECT { Left = pad + cardW + gap, Top = row2Y, Right = pad + innerW, Bottom = row2Y + cardH };

        DrawProfileCard(
            g, fullRect, HitId.CardFull, HitId.InfoFull,
            selected: _personalMode == SetupInstallMode.Complete,
            title: "Full",
            badgeText: "RECOMMENDED",
            badgeW: S(92),
            line1: "All 13 layers ON: Firewall, Privacy DNS, Guard Block, Device & Neural AI",
            line2: "Includes AI Agent Guard + hooks for 11 coding agents & MCP Guard",
            meta: "All shields ON · ~45 MB");

        DrawProfileCard(
            g, partialRect, HitId.CardPartial, HitId.InfoPartial,
            selected: _personalMode == SetupInstallMode.Light,
            title: "Partial",
            badgeText: "NO HOOKS",
            badgeW: S(72),
            line1: "Firewall, Privacy DNS, Guard Block, Device Shield & LockTier Neural AI",
            line2: "Zero changes to AI coding agent configs — passive MCP/extension audit",
            meta: "Core + Neural · ~45 MB");

        DrawProfileCard(
            g, slimRect, HitId.CardSlim, HitId.InfoSlim,
            selected: _personalMode == SetupInstallMode.Slim,
            title: "Slim",
            badgeText: "PERSONAL",
            badgeW: S(72),
            line1: "Clean everyday PC shield: Firewall, DNS, Guard, Device & Neural AI",
            line2: "No AI Agent/Enterprise clutter · Update to Full anytime in Settings",
            meta: "Simple UI · ~42 MB");

        DrawProfileCard(
            g, customRect, HitId.CardCustom, HitId.InfoCustom,
            selected: _personalMode == SetupInstallMode.Optional,
            title: "Custom",
            badgeText: "PICK MODULES",
            badgeW: S(88),
            line1: "Choose individual shields, Neural AI, hooks & autostart below",
            line2: "Optional collapsible legacy self-hosted Blackbox / DKG modules",
            meta: $"{CountSelectedComponents()} of 8 selected");

        y = row2Y + cardH + S(10);

        // Expandable Custom component panel (ONLY rendered when Custom is active!)
        if (_personalMode == SetupInstallMode.Optional)
        {
            y = DrawCustomComponentsPanel(g, pad, innerW, y);
        }

        // Compact Install Path & Quick Toggles strip (40 px)
        y = DrawPathAndOptionsStrip(g, pad, innerW, y);

        // Compact Theme-Matched Consent / Agree Bar (NO loud green!)
        DrawCompactAgreeStrip(g, pad, innerW, y, footerTop);
    }

    private void DrawProfileCard(
        nint g,
        RECT bounds,
        HitId cardHit,
        HitId infoHit,
        bool selected,
        string title,
        string badgeText,
        int badgeW,
        string line1,
        string line2,
        string meta)
    {
        float x = bounds.Left;
        float y = bounds.Top;
        float w = bounds.Right - bounds.Left;
        float h = bounds.Bottom - bounds.Top;
        bool hovered = _hoverId == cardHit;

        if (selected)
        {
            SetupGdiPlus.FillRoundedRectGradient(g, x, y, w, h, S(7), _palette.CardActiveTop, _palette.CardActiveBottom);
            SetupGdiPlus.DrawRoundedRect(g, x, y, w, h, S(7), _palette.Accent, 1.5f);
            SetupGdiPlus.DrawLine(g, x + S(10), y + 1, x + w - S(10), y + 1, _palette.CardActiveHighlight, 1f);
        }
        else
        {
            SetupGdiPlus.FillRoundedRect(g, x, y, w, h, S(7), hovered ? _palette.SurfaceHover : _palette.Surface);
            SetupGdiPlus.DrawRoundedRect(g, x, y, w, h, S(7), hovered ? _palette.BorderStrong : _palette.Border, 1f);
        }

        // Radio ring
        float radioX = x + S(12);
        float radioY = y + S(13);
        float radioD = S(15);
        if (selected)
        {
            SetupGdiPlus.DrawEllipse(g, radioX, radioY, radioD, radioD, _palette.Accent, 1.8f);
            float dot = S(6.5f);
            SetupGdiPlus.FillEllipse(g, radioX + (radioD - dot) / 2f, radioY + (radioD - dot) / 2f, dot, dot, _palette.Accent);
        }
        else
        {
            SetupGdiPlus.DrawEllipse(g, radioX, radioY, radioD, radioD, _palette.TextMuted, 1.4f);
        }

        // Title + Badge
        float titleX = radioX + radioD + S(8);
        DrawPillBadge(
            g, (int)(x + w - badgeW - S(10)), (int)(y + S(11)), badgeW, S(18),
            badgeText,
            selected ? _palette.PillFill : _palette.BtnBg,
            selected ? _palette.Accent : _palette.Border,
            selected ? _palette.PillText : _palette.TextSecondary);
        SetupGdiPlus.DrawText(g, title, _gpCardTitle, titleX, y + S(10), (x + w - badgeW - S(16)) - titleX, S(21), _palette.TextPrimary, _fmtNearCenter);

        // Two crisp lines
        uint txtColor = selected ? _palette.TextPrimary : _palette.TextSecondary;
        SetupGdiPlus.DrawText(g, line1, _gpSmall, x + S(12), y + S(38), w - S(24), S(18), txtColor, _fmtNearCenter);
        SetupGdiPlus.DrawText(g, line2, _gpSmall, x + S(12), y + S(58), w - S(24), S(18), _palette.TextMuted, _fmtNearCenter);

        // Divider + Footer meta + "What's included ⓘ"
        SetupGdiPlus.DrawLine(g, x + S(12), y + h - S(30), x + w - S(12), y + h - S(30), _palette.Border, 1f);
        SetupGdiPlus.DrawText(g, meta, _gpSmall, x + S(12), y + h - S(25), w - S(136), S(20), _palette.TextMuted, _fmtNearCenter);

        _hitZones.Add(new HitZone(cardHit, bounds));

        int infoW = S(116);
        var infoRect = new RECT
        {
            Left = (int)(x + w - infoW - S(10)),
            Top = (int)(y + h - S(26)),
            Right = (int)(x + w - S(10)),
            Bottom = (int)(y + h - S(4)),
        };
        bool infoHover = _hoverId == infoHit;
        SetupGdiPlus.DrawText(
            g, "What's included ⓘ", _gpSmall,
            infoRect.Left, infoRect.Top, infoW, infoRect.Bottom - infoRect.Top,
            infoHover ? _palette.AccentHover : _palette.Accent, _fmtFarCenter);
        _hitZones.Add(new HitZone(infoHit, infoRect));
    }

    private int DrawCustomComponentsPanel(nint g, int pad, int innerW, int y)
    {
        int compH = S(114);
        SetupGdiPlus.FillRoundedRect(g, pad, y, innerW, compH, S(6), _palette.Surface);
        SetupGdiPlus.DrawRoundedRect(g, pad, y, innerW, compH, S(6), _palette.BorderStrong, 1f);

        int cx = pad + S(14);
        SetupGdiPlus.DrawText(g, "CUSTOM PROTECTION MODULES", _gpBadge, cx, y + S(7), innerW - S(28), S(15), _palette.TextMuted, _fmtNearCenter);
        SetupGdiPlus.DrawLine(g, cx, y + S(25), pad + innerW - S(14), y + S(25), _palette.Border, 1f);

        int colW = (innerW - S(36)) / 2;
        int col2X = cx + colW + S(8);
        int rowH = S(22);

        DrawCheckRow(g, HitId.OptFirewallCheck, cx, y + S(30), colW, rowH, _optFirewallShield, "Windows Service & Outbound Firewall Shield", _gpSmall);
        DrawCheckRow(g, HitId.OptPrivacyCheck, cx, y + S(56), colW, rowH, _optPrivacyShield, "Privacy Shield DNS-over-HTTPS Blocker", _gpSmall);
        DrawCheckRow(g, HitId.OptDeviceShieldCheck, cx, y + S(82), colW, rowH, _optDeviceShield, "Device Shield (ClickFix & Crypto-Clipper)", _gpSmall);

        DrawCheckRow(g, HitId.OptNeuralCheck, col2X, y + S(30), colW, rowH, _optNeuralGuard, "LockTier Neural AI (Local CPU ONNX + Auto-Sync)", _gpSmall);
        DrawCheckRow(g, HitId.OptHooksCheck, col2X, y + S(56), colW, rowH, _optAgentHooks, "AI Coding Agent Hooks (11 harnesses)", _gpSmall);
        DrawCheckRow(g, HitId.OptAutostartCheck, col2X, y + S(82), colW, rowH, _optAutostartAndFeed, "Autostart, Tray & LockTierGuard Feed", _gpSmall);

        y += compH + S(8);

        // Collapsible legacy Blackbox/DKG bar
        bool showLegacy = _showAdvancedLegacy || _optBlackbox || _optDkg;
        int legacyH = showLegacy ? S(62) : S(28);
        bool legacyHover = _hoverId == HitId.AdvancedLegacyToggle;
        SetupGdiPlus.FillRoundedRect(g, pad, y, innerW, legacyH, S(6), legacyHover && !showLegacy ? _palette.SurfaceHover : _palette.Surface);
        SetupGdiPlus.DrawRoundedRect(g, pad, y, innerW, legacyH, S(6), legacyHover ? _palette.BorderStrong : _palette.Border, 1f);

        var toggleRect = new RECT { Left = pad, Top = y, Right = pad + innerW, Bottom = y + (showLegacy ? S(24) : legacyH) };
        _hitZones.Add(new HitZone(HitId.AdvancedLegacyToggle, toggleRect));

        if (!showLegacy)
        {
            SetupGdiPlus.DrawText(
                g, "▸  Advanced: Optional self-hosted legacy Blackbox / Node.js DKG nodes (not needed for normal use)",
                _gpSmall, cx, y + S(5), innerW - S(28), S(18), legacyHover ? _palette.TextPrimary : _palette.TextMuted, _fmtNearCenter);
        }
        else
        {
            SetupGdiPlus.DrawText(
                g, "▾  LEGACY SELF-HOSTED NODES (ADVANCED · HEAVY DISK/RAM)",
                _gpBadge, cx, y + S(5), innerW - S(28), S(16), legacyHover ? _palette.TextPrimary : _palette.TextMuted, _fmtNearCenter);
            DrawCheckRow(g, HitId.OptBlackboxCheck, cx, y + S(30), colW, rowH, _optBlackbox, "Full Local Blackbox Server (Python/Node)", _gpSmall);
            DrawCheckRow(g, HitId.OptDkgCheck, col2X, y + S(30), colW, rowH, _optDkg, "Full Local DKG Node (Node.js)", _gpSmall);
        }

        return y + legacyH + S(8);
    }

    private void DrawEnterpriseTabBody(nint g, int pad, int innerW, int y, int footerTop)
    {
        // Card 1: Offline ECDSA P-256 License Activation
        int licCardH = S(128);
        SetupGdiPlus.FillRoundedRectGradient(g, pad, y, innerW, licCardH, S(7), _palette.CardActiveTop, _palette.CardActiveBottom);
        SetupGdiPlus.DrawRoundedRect(g, pad, y, innerW, licCardH, S(7), _palette.BorderStrong, 1f);

        int cx = pad + S(16);
        int cw = innerW - S(32);

        SetupGdiPlus.DrawText(g, "ENTERPRISE LICENSE KEY (100% OFFLINE ECDSA P-256)", _gpSection, cx, y + S(10), cw - S(124), S(16), _palette.TextPrimary, _fmtNearCenter);

        var infoRect = new RECT { Left = pad + innerW - S(132), Top = y + S(8), Right = pad + innerW - S(14), Bottom = y + S(28) };
        bool infoHover = _hoverId == HitId.InfoEnterprise;
        SetupGdiPlus.DrawText(g, "What's included ⓘ", _gpSmall, infoRect.Left, infoRect.Top, S(118), S(20), infoHover ? _palette.AccentHover : _palette.Accent, _fmtFarCenter);
        _hitZones.Add(new HitZone(HitId.InfoEnterprise, infoRect));

        SetupGdiPlus.DrawText(
            g, "Paste an islic1… license key or load a .lic/.key file. Verified strictly offline — zero phone-home.",
            _gpSmall, cx, y + S(29), cw, S(18), _palette.TextSecondary, _fmtNearCenter);

        // Input frame around native EDIT control + Load / Clear buttons
        int inputY = y + S(54);
        int inputH = S(32);
        int inputW = cw - S(196);
        SetupGdiPlus.FillRoundedRect(g, cx, inputY, inputW, inputH, S(5), _palette.FooterBg);
        SetupGdiPlus.DrawRoundedRect(
            g, cx, inputY, inputW, inputH, S(5),
            _enterpriseLicenseVerification is { IsValid: true } ? _palette.SuccessBorder
                : HasInvalidEnterpriseKey ? _palette.ErrorBorder : _palette.BorderStrong,
            1f);

        var loadLicRect = new RECT { Left = cx + inputW + S(8), Top = inputY, Right = cx + inputW + S(126), Bottom = inputY + inputH };
        var clearLicRect = new RECT { Left = loadLicRect.Right + S(6), Top = inputY, Right = cx + cw, Bottom = inputY + inputH };
        DrawButton(g, HitId.EntLoadLicenseBtn, loadLicRect, "Load .lic / .key", primary: false, danger: false, enabled: true);
        DrawButton(g, HitId.EntClearLicenseBtn, clearLicRect, "Clear", primary: false, danger: false, enabled: !string.IsNullOrWhiteSpace(_enterpriseLicenseKey));

        // Verification status line
        int statusY = inputY + inputH + S(8);
        if (_enterpriseLicenseVerification is { IsValid: true } valid)
        {
            string fileHint = string.IsNullOrWhiteSpace(_enterpriseLicenseFileName) ? string.Empty : $" ({_enterpriseLicenseFileName})";
            string exp = valid.ExpiresUtc == DateTimeOffset.MaxValue ? "Perpetual" : valid.ExpiresUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            string okText = $"VALID{fileHint} · {valid.Organization} · {valid.Tier} · {valid.Seats} seat(s) · Exp {exp}";
            SetupGdiPlus.DrawText(g, okText, _gpSmall, cx, statusY, cw, S(20), _palette.SuccessText, _fmtNearCenter);
        }
        else if (HasInvalidEnterpriseKey)
        {
            string errText = $"INVALID KEY: {_enterpriseLicenseVerification!.StatusMessage}";
            SetupGdiPlus.DrawText(g, errText, _gpSmall, cx, statusY, cw, S(20), _palette.ErrorText, _fmtNearCenter);
        }
        else
        {
            SetupGdiPlus.DrawText(
                g, "No key entered yet — you can paste/load one now for automatic activation or activate later inside LockTier.",
                _gpSmall, cx, statusY, cw, S(20), _palette.TextMuted, _fmtNearCenter);
        }

        y += licCardH + S(10);

        // Card 2: Automated Managed Policy & Enterprise Hardening
        int polCardH = S(132);
        SetupGdiPlus.FillRoundedRect(g, pad, y, innerW, polCardH, S(7), _palette.Surface);
        SetupGdiPlus.DrawRoundedRect(g, pad, y, innerW, polCardH, S(7), _palette.Border, 1f);

        SetupGdiPlus.DrawText(g, "AUTOMATED ENTERPRISE POLICY & HARDENING", _gpSection, cx, y + S(10), cw, S(16), _palette.TextMuted, _fmtNearCenter);

        int polRowY = y + S(32);
        int polRowH = S(30);
        string policyLabel = string.IsNullOrWhiteSpace(_enterprisePolicyPath)
            ? "Managed Policy JSON: None (using built-in preset below)"
            : $"Managed Policy JSON: {Path.GetFileName(_enterprisePolicyPath)}";
        SetupGdiPlus.DrawText(g, policyLabel, _gpSmall, cx, polRowY, cw - S(196), polRowH, _palette.TextSecondary, _fmtNearCenter);

        var loadPolRect = new RECT { Left = cx + cw - S(188), Top = polRowY, Right = cx + cw - S(68), Bottom = polRowY + polRowH };
        var clearPolRect = new RECT { Left = loadPolRect.Right + S(6), Top = polRowY, Right = cx + cw, Bottom = polRowY + polRowH };
        DrawButton(g, HitId.EntLoadPolicyBtn, loadPolRect, "Load policy…", primary: false, danger: false, enabled: true);
        DrawButton(g, HitId.EntClearPolicyBtn, clearPolRect, "Clear", primary: false, danger: false, enabled: !string.IsNullOrWhiteSpace(_enterprisePolicyPath));

        SetupGdiPlus.DrawLine(g, cx, polRowY + polRowH + S(8), pad + innerW - S(16), polRowY + polRowH + S(8), _palette.Border, 1f);

        int chkY = polRowY + polRowH + S(14);
        DrawCheckRow(
            g, HitId.EntHardenedPresetCheck, cx, chkY, cw, S(22), _entHardenedPreset,
            "Deploy Hardened Enterprise Policy (locks Firewall, Privacy DNS & Neural AI ON; enforces PII DLP & Circuit Breaker)",
            _gpSmall);
        DrawCheckRow(
            g, HitId.EntStrictOfflineCheck, cx, chkY + S(24), cw, S(22), _entStrictOffline,
            "Force Strict Offline / Air-Gap mode (disables all outbound feeds & model auto-sync; Community sharing always OFF)",
            _gpSmall);

        y += polCardH + S(10);

        // Compact Install Path & Options Strip + Theme-Matched Agree Strip
        y = DrawPathAndOptionsStrip(g, pad, innerW, y);
        DrawCompactAgreeStrip(g, pad, innerW, y, footerTop);
    }

    private int DrawPathAndOptionsStrip(nint g, int pad, int innerW, int y)
    {
        int stripH = S(38);
        SetupGdiPlus.FillRoundedRect(g, pad, y, innerW, stripH, S(6), _palette.Surface);
        SetupGdiPlus.DrawRoundedRect(g, pad, y, innerW, stripH, S(6), _palette.Border, 1f);

        int ox = pad + S(14);
        int changeW = S(76);
        int chk1X = pad + innerW - S(236);
        int chk2X = pad + innerW - S(122);
        int changeRight = chk1X - S(10);
        int changeLeft = changeRight - changeW;
        int pathMaxW = Math.Max(S(110), changeLeft - (ox + S(38)) - S(8));

        SetupGdiPlus.DrawText(g, "Path:", _gpSmall, ox, y, S(38), stripH, _palette.TextMuted, _fmtNearCenter);
        SetupGdiPlus.DrawText(g, _installDir, _gpMono, ox + S(38), y, pathMaxW, stripH, _palette.TextPrimary, _fmtNearCenter);

        var browseRect = new RECT { Left = changeLeft, Top = y + S(6), Right = changeRight, Bottom = y + stripH - S(6) };
        DrawButton(g, HitId.BrowseInstallDirBtn, browseRect, "Change…", primary: false, danger: false, enabled: true);

        DrawCheckRow(g, HitId.ShortcutCheck, chk1X, y + S(7), S(108), S(24), _createShortcut, "Start Menu", _gpSmall);
        DrawCheckRow(g, HitId.LaunchCheck, chk2X, y + S(7), S(116), S(24), _startAfterInstall, "Launch after", _gpSmall);

        return y + stripH + S(8);
    }

    private void DrawCompactAgreeStrip(nint g, int pad, int innerW, int y, int footerTop)
    {
        int agreeH = Math.Max(S(44), Math.Min(footerTop - y - S(10), _optBlackbox ? S(68) : S(46)));

        // Theme-matched styling ONLY (NO loud green box!)
        uint bg = _acceptRisk ? _palette.CardActiveTop : _palette.Surface;
        uint border = _acceptRisk ? _palette.Accent : _palette.BorderStrong;
        uint barColor = _acceptRisk ? _palette.Accent : _palette.BorderStrong;

        SetupGdiPlus.FillRoundedRect(g, pad, y, innerW, agreeH, S(6), bg);
        SetupGdiPlus.DrawRoundedRect(g, pad, y, innerW, agreeH, S(6), border, 1f);
        SetupGdiPlus.FillRoundedRect(g, pad + S(4), y + S(7), S(3), agreeH - S(14), S(1.5f), barColor);

        int rx = pad + S(16);
        int scopeLinkW = S(102);
        int checkW = innerW - S(32) - scopeLinkW - S(8);

        string agreeLabel = _optBlackbox
            ? "I confirm installing LockTier (GPL-3.0, zero telemetry) & accept Blackbox Reporter Terms."
            : "I confirm installing LockTier on this PC (GPL-3.0 · zero telemetry · original DNS preserved).";

        DrawCheckRow(g, HitId.AgreeRow, rx, y + (_optBlackbox ? S(8) : (agreeH - S(22)) / 2), checkW, S(22), _acceptRisk, agreeLabel, _gpSmall);

        if (_optBlackbox)
        {
            DrawCheckRow(
                g, HitId.AutoShareRow, rx, y + S(36), checkW, S(22), _enableAutomaticThreatSharing,
                "Optional: enable automatic community threat sharing via Blackbox (unchecked by default).",
                _gpSmall);
        }

        var scopeRect = new RECT
        {
            Left = pad + innerW - scopeLinkW - S(12),
            Top = y + (_optBlackbox ? S(8) : (agreeH - S(22)) / 2),
            Right = pad + innerW - S(12),
            Bottom = y + (_optBlackbox ? S(30) : (agreeH + S(22)) / 2),
        };
        bool scopeHover = _hoverId == HitId.WriteScopeLink;
        SetupGdiPlus.DrawText(
            g, "System paths ▸", _gpSmall,
            scopeRect.Left, scopeRect.Top, scopeLinkW, S(22),
            scopeHover ? _palette.AccentHover : _palette.Accent, _fmtFarCenter);
        _hitZones.Add(new HitZone(HitId.WriteScopeLink, scopeRect));
    }

    private void DrawProfileInfoBody(nint g, int pad, int innerW, int footerTop)
    {
        var details = SetupProfileCatalog.Get(_infoProfileMode);
        int y = S(98);

        // Top action strip
        SetupGdiPlus.DrawText(g, details.Name, _gpCardTitle, pad, y, innerW - S(290), S(26), _palette.TextPrimary, _fmtNearCenter);
        DrawPillBadge(g, pad + S(215), y + S(3), S(104), S(20), details.Badge, _palette.PillFill, _palette.Accent, _palette.PillText);

        var backRect = new RECT { Left = pad + innerW - S(106), Top = y - S(1), Right = pad + innerW, Bottom = y + S(29) };
        var selectRect = new RECT { Left = backRect.Left - S(156), Top = y - S(1), Right = backRect.Left - S(8), Bottom = y + S(29) };
        DrawButton(g, HitId.SelectInfoProfileBtn, selectRect, "Select this profile", primary: true, danger: false, enabled: true);
        DrawButton(g, HitId.BackFromInfoBtn, backRect, "← Back", primary: false, danger: false, enabled: true);

        y += S(34);
        SetupGdiPlus.DrawText(g, details.Tagline, _gpBody, pad, y, innerW, S(20), _palette.TextSecondary, _fmtNearCenter);
        y += S(28);

        // Two clean columns: Installed & Enabled | Protected Against
        int gap = S(12);
        int colW = (innerW - gap) / 2;
        int noteH = S(62);
        int colH = Math.Max(S(190), footerTop - y - noteH - S(18));

        DrawChecklistCard(g, pad, y, colW, colH, "WHAT GETS INSTALLED & ENABLED", details.InstalledItems);
        DrawChecklistCard(g, pad + colW + gap, y, colW, colH, "WHAT GETS PROTECTED", details.ProtectedAgainst);

        y += colH + S(10);

        // Bottom footprint + exclusion card
        SetupGdiPlus.FillRoundedRect(g, pad, y, innerW, noteH, S(6), _palette.Surface);
        SetupGdiPlus.DrawRoundedRect(g, pad, y, innerW, noteH, S(6), _palette.Border, 1f);
        SetupGdiPlus.DrawText(g, $"Footprint: {details.Footprint}", _gpSmall, pad + S(14), y + S(8), innerW - S(28), S(18), _palette.Accent, _fmtNearCenter);
        SetupGdiPlus.DrawText(g, details.NotIncludedNote, _gpSmall, pad + S(14), y + S(28), innerW - S(28), S(30), _palette.TextSecondary, _fmtNear);
    }

    private void DrawChecklistCard(nint g, int x, int y, int w, int h, string heading, string[] items)
    {
        SetupGdiPlus.FillRoundedRect(g, x, y, w, h, S(7), _palette.Surface);
        SetupGdiPlus.DrawRoundedRect(g, x, y, w, h, S(7), _palette.Border, 1f);
        SetupGdiPlus.DrawText(g, heading, _gpBadge, x + S(14), y + S(10), w - S(28), S(16), _palette.TextMuted, _fmtNearCenter);
        SetupGdiPlus.DrawLine(g, x + S(14), y + S(30), x + w - S(14), y + S(30), _palette.Border, 1f);

        int iy = y + S(38);
        int step = Math.Max(S(26), (h - S(46)) / Math.Max(1, items.Length));
        foreach (var line in items)
        {
            SetupGdiPlus.DrawCheckmark(g, x + S(14), iy + S(3), S(11), _palette.Accent, 1.6f);
            SetupGdiPlus.DrawText(g, line, _gpSmall, x + S(31), iy, w - S(42), step, _palette.TextPrimary, _fmtNear);
            iy += step;
        }
    }

    private void DrawCheckRow(
        nint g, HitId id, int x, int y, int w, int h, bool isChecked, string label, nint fontHandle = 0)
    {
        bool hovered = _hoverId == id;
        int box = S(14);
        int boxY = y + ((h - box) / 2);

        if (isChecked)
        {
            SetupGdiPlus.FillRoundedRect(g, x, boxY, box, box, S(4), _palette.Accent);
            SetupGdiPlus.DrawRoundedRect(g, x, boxY, box, box, S(4), _palette.AccentHover, 1f);
            SetupGdiPlus.DrawCheckmark(g, x + S(2), boxY + S(2), box - S(4), _palette.AccentContrast, 1.8f);
        }
        else
        {
            SetupGdiPlus.FillRoundedRect(g, x, boxY, box, box, S(4), _palette.FooterBg);
            SetupGdiPlus.DrawRoundedRect(g, x, boxY, box, box, S(4), hovered ? _palette.Accent : _palette.BorderStrong, 1.3f);
        }

        SetupGdiPlus.DrawText(
            g, label, fontHandle == nint.Zero ? _gpBody : fontHandle, x + box + S(8), y, w - box - S(10), h,
            hovered ? _palette.TextPrimary : _palette.TextSecondary,
            _fmtNearCenter);

        _hitZones.Add(new HitZone(id, new RECT { Left = x, Top = y, Right = x + w, Bottom = y + h }));
    }

    private void DrawScopeBody(nint g, int pad, int innerW, int footerTop)
    {
        int y = S(100);
        SetupGdiPlus.DrawText(
            g, "Write scope — files, services & registry entries touched by LockTier Setup",
            _gpBodyBold, pad, y, innerW - S(146), S(24), _palette.TextPrimary, _fmtNearCenter);

        var backRect = new RECT { Left = pad + innerW - S(132), Top = y - S(2), Right = pad + innerW, Bottom = y + S(28) };
        DrawButton(g, HitId.BackFromScopeBtn, backRect, "← Back to setup", primary: false, danger: false, enabled: true);

        y += S(38);
        int boxH = Math.Max(S(160), footerTop - y - S(14));
        uint editBgArgb = _palette.IsDark ? _palette.FooterBg : _palette.Surface;
        SetupGdiPlus.FillRoundedRect(g, pad, y, innerW, boxH, S(6), editBgArgb);
        SetupGdiPlus.DrawRoundedRect(g, pad, y, innerW, boxH, S(6), _palette.Border, 1f);
    }

    private void DrawProgressBody(nint g, int pad, int innerW, int footerTop)
    {
        int y = S(100);
        int statusH = S(98);

        bool failed = !_installing && _installResult is { Success: false };
        bool succeeded = !_installing && _installResult is { Success: true };

        uint cardBorder = failed ? _palette.ErrorBorder : succeeded ? _palette.SuccessBorder : _palette.Border;
        SetupGdiPlus.FillRoundedRect(g, pad, y, innerW, statusH, S(7), _palette.Surface);
        SetupGdiPlus.DrawRoundedRect(g, pad, y, innerW, statusH, S(7), cardBorder, 1f);

        int cx = pad + S(18);
        int cw = innerW - S(36);

        string opTitle = _lastOperationWasUninstall
            ? (_installing ? "Uninstalling LockTier..." : failed ? "Uninstall failed" : "Uninstall completed")
            : _lastOperationWasRepair
                ? (_installing ? "Repairing LockTier..." : failed ? "Repair failed" : "Repair completed")
                : _existing.Exists
                    ? (_installing ? "Updating LockTier..." : failed ? "Update failed" : "LockTier updated")
                    : (_installing ? "Installing LockTier..." : failed ? "Installation failed" : "LockTier installed");

        uint titleColor = failed ? _palette.ErrorText : succeeded ? _palette.SuccessText : _palette.TextPrimary;
        SetupGdiPlus.DrawText(g, opTitle, _gpCardTitle, cx, y + S(13), cw - S(90), S(24), titleColor, _fmtNearCenter);

        var elapsed = _opClock.Elapsed;
        string clockText = string.Create(CultureInfo.InvariantCulture, $"{elapsed:mm\\:ss}");
        SetupGdiPlus.DrawText(g, clockText, _gpMono, pad + innerW - S(86), y + S(15), S(68), S(20), _palette.TextSecondary, _fmtFarCenter);

        string stepDisplay = failed
            ? (_installResult?.Message ?? "Installation failed.")
            : _currentStepText;
        SetupGdiPlus.DrawText(
            g, stepDisplay, _gpSmall, cx, y + S(40), cw, S(20),
            failed ? _palette.ErrorText : _palette.TextSecondary,
            _fmtNearCenter);

        int barY = y + S(70);
        int barH = S(9);
        SetupGdiPlus.FillRoundedRect(g, cx, barY, cw, barH, S(4.5f), _palette.Border);

        if (failed)
        {
            SetupGdiPlus.FillRoundedRect(g, cx, barY, cw, barH, S(4.5f), _palette.ErrorAccent);
        }
        else if (succeeded)
        {
            SetupGdiPlus.FillRoundedRectGradient(
                g, cx, barY, cw, barH, S(4.5f), _palette.SuccessAccent, _palette.SuccessText, SetupGdiPlus.LinearGradientHorizontal);
        }
        else
        {
            float segW = Math.Max(S(110), cw * 0.34f);
            float travel = cw + segW;
            float t = _animPhase / 1000f;
            float segX = cx - segW + (t * travel);
            SetupGdiPlus.SetClip(g, cx, barY, cw, barH);
            SetupGdiPlus.FillRoundedRectGradient(
                g, segX, barY, segW, barH, S(4.5f), _palette.AccentPressed, _palette.AccentHover, SetupGdiPlus.LinearGradientHorizontal);
            SetupGdiPlus.ResetClip(g);
        }

        int logTop = y + statusH + S(12);
        int logBoxH = Math.Max(S(160), footerTop - logTop - S(14));
        uint logBg = _palette.IsDark ? _palette.FooterBg : _palette.Surface;
        SetupGdiPlus.FillRoundedRect(g, pad, logTop, innerW, logBoxH, S(6), logBg);
        SetupGdiPlus.DrawRoundedRect(g, pad, logTop, innerW, logBoxH, S(6), _palette.Border, 1f);
        SetupGdiPlus.DrawText(g, "INSTALLATION LOG", _gpBadge, pad + S(14), logTop + S(7), S(160), S(14), _palette.TextMuted, _fmtNearCenter);
    }

    private void DrawFooter(nint g, int pad, int innerW, int footerTop, int h)
    {
        SetupGdiPlus.FillRect(g, 0, footerTop, _clientW, h - footerTop, _palette.FooterBg);
        SetupGdiPlus.DrawLine(g, 0, footerTop, _clientW, footerTop, _palette.Border, 1f);

        int btnH = S(34);
        int btnY = footerTop + ((h - footerTop - btnH) / 2);

        if (_mode == ViewMode.Progress)
        {
            if (_installing)
            {
                SetupGdiPlus.DrawText(
                    g, "Do not turn off your computer while LockTier files are being written.",
                    _gpSmall, pad, btnY, innerW - S(130), btnH, _palette.TextMuted, _fmtNearCenter);

                var cancelRect = new RECT { Left = pad + innerW - S(106), Top = btnY, Right = pad + innerW, Bottom = btnY + btnH };
                DrawButton(g, HitId.CloseBtn, cancelRect, "Cancel", primary: false, danger: false, enabled: false);
                return;
            }

            if (_installResult is { Success: false })
            {
                var backRect = new RECT { Left = pad, Top = btnY, Right = pad + S(134), Bottom = btnY + btnH };
                DrawButton(g, HitId.BackAfterErrorBtn, backRect, "← Back to setup", primary: false, danger: false, enabled: true);
            }

            var closeRect = new RECT { Left = pad + innerW - S(106), Top = btnY, Right = pad + innerW, Bottom = btnY + btnH };
            DrawButton(g, HitId.CloseBtn, closeRect, "Close", primary: true, danger: false, enabled: true);
            return;
        }

        if (_existing.Exists)
        {
            int bx = pad;
            if (_existing.DesktopPath is not null)
            {
                var openRect = new RECT { Left = bx, Top = btnY, Right = bx + S(102), Bottom = btnY + btnH };
                DrawButton(g, HitId.OpenLockTierBtn, openRect, "Open LockTier", primary: false, danger: false, enabled: true);
                bx += S(108);
            }

            var repairRect = new RECT { Left = bx, Top = btnY, Right = bx + S(78), Bottom = btnY + btnH };
            DrawButton(g, HitId.RepairBtn, repairRect, "Repair", primary: false, danger: false, enabled: true);
            bx += S(84);

            var uninstallRect = new RECT { Left = bx, Top = btnY, Right = bx + S(86), Bottom = btnY + btnH };
            DrawButton(g, HitId.UninstallBtn, uninstallRect, "Uninstall", primary: false, danger: true, enabled: true);
        }
        else if (_mode == ViewMode.Configure)
        {
            SetupGdiPlus.DrawText(
                g, "Open-source (GPL-3.0) · Signed local protection",
                _gpSmall, pad, btnY, innerW - S(290), btnH, _palette.TextMuted, _fmtNearCenter);
        }

        int cancelW = S(96);
        int installW = S(162);
        var rightCancelRect = new RECT { Left = pad + innerW - cancelW, Top = btnY, Right = pad + innerW, Bottom = btnY + btnH };
        var rightInstallRect = new RECT
        {
            Left = rightCancelRect.Left - S(10) - installW,
            Top = btnY,
            Right = rightCancelRect.Left - S(10),
            Bottom = btnY + btnH,
        };

        DrawButton(g, HitId.CloseBtn, rightCancelRect, "Cancel", primary: false, danger: false, enabled: true);

        string installLabel = _enterpriseTabActive
            ? (_existing.Exists ? "Update Enterprise" : "Install Enterprise")
            : (_existing.Exists ? "Update LockTier" : "Install LockTier");
        bool canInstall = _acceptRisk && !HasInvalidEnterpriseKey;
        DrawButton(g, HitId.InstallBtn, rightInstallRect, installLabel, primary: true, danger: false, enabled: canInstall);
    }

    private void DrawPillBadge(
        nint g, int x, int y, int w, int h, string text, uint fill, uint border, uint fg)
    {
        SetupGdiPlus.FillRoundedRect(g, x, y, w, h, h / 2f, fill);
        SetupGdiPlus.DrawRoundedRect(g, x, y, w, h, h / 2f, border, 1f);
        SetupGdiPlus.DrawText(g, text, _gpBadge, x, y, w, h, fg, _fmtCenter);
    }

    private void DrawButton(
        nint g, HitId id, RECT bounds, string caption, bool primary, bool danger, bool enabled)
    {
        float x = bounds.Left;
        float y = bounds.Top;
        float w = bounds.Right - bounds.Left;
        float h = bounds.Bottom - bounds.Top;

        bool hovered = enabled && _hoverId == id;
        bool pressed = enabled && _pressedId == id;

        if (!enabled)
        {
            SetupGdiPlus.FillRoundedRect(g, x, y, w, h, S(6), _palette.BtnDisabledBg);
            SetupGdiPlus.DrawRoundedRect(g, x, y, w, h, S(6), _palette.Border, 1f);
            SetupGdiPlus.DrawText(g, caption, _gpBodyBold, x, y, w, h, _palette.TextMuted, _fmtCenter);
            return;
        }

        if (primary)
        {
            uint fill = pressed ? _palette.AccentPressed : hovered ? _palette.AccentHover : _palette.Accent;
            SetupGdiPlus.FillRoundedRect(g, x, y, w, h, S(6), fill);
            SetupGdiPlus.DrawRoundedRect(g, x, y, w, h, S(6), _palette.AccentHover, 1f);
            SetupGdiPlus.DrawText(g, caption, _gpBodyBold, x, y, w, h, _palette.AccentContrast, _fmtCenter);
        }
        else if (danger)
        {
            uint bg = pressed ? _palette.DangerBg : hovered ? _palette.DangerHover : _palette.BtnBg;
            uint border = hovered ? _palette.DangerBorder : _palette.DangerBg;
            uint fg = hovered ? _palette.DangerText : _palette.ErrorAccent;
            SetupGdiPlus.FillRoundedRect(g, x, y, w, h, S(6), bg);
            SetupGdiPlus.DrawRoundedRect(g, x, y, w, h, S(6), border, 1f);
            SetupGdiPlus.DrawText(g, caption, _gpBody, x, y, w, h, fg, _fmtCenter);
        }
        else
        {
            uint bg = pressed ? _palette.BtnPressed : hovered ? _palette.BtnHover : _palette.BtnBg;
            uint border = hovered ? _palette.BorderStrong : _palette.Border;
            SetupGdiPlus.FillRoundedRect(g, x, y, w, h, S(6), bg);
            SetupGdiPlus.DrawRoundedRect(g, x, y, w, h, S(6), border, 1f);
            SetupGdiPlus.DrawText(g, caption, _gpBody, x, y, w, h, _palette.TextPrimary, _fmtCenter);
        }

        _hitZones.Add(new HitZone(id, bounds));
    }

    private HitId HitTest(int x, int y)
    {
        for (int i = _hitZones.Count - 1; i >= 0; i--)
        {
            var zone = _hitZones[i];
            if (!zone.Enabled) continue;
            if (x >= zone.Bounds.Left && x < zone.Bounds.Right &&
                y >= zone.Bounds.Top && y < zone.Bounds.Bottom)
            {
                return zone.Id;
            }
        }

        return HitId.None;
    }

    private void HandleMouseMove(nint lParam)
    {
        if (!_trackingMouse)
        {
            var tme = new TRACKMOUSEEVENT
            {
                cbSize = (uint)Marshal.SizeOf<TRACKMOUSEEVENT>(),
                dwFlags = 0x00000002,
                hwndTrack = _hwnd,
            };
            _ = NativeMethods.TrackMouseEvent(ref tme);
            _trackingMouse = true;
        }

        int x = unchecked((short)(lParam & 0xFFFF));
        int y = unchecked((short)((lParam >> 16) & 0xFFFF));
        var hit = HitTest(x, y);
        if (hit != _hoverId)
        {
            _hoverId = hit;
            InvalidateWindow();
        }
    }

    private void HandleLButtonDown(nint lParam)
    {
        int x = unchecked((short)(lParam & 0xFFFF));
        int y = unchecked((short)((lParam >> 16) & 0xFFFF));
        _pressedId = HitTest(x, y);
        if (_pressedId != HitId.None)
        {
            _ = NativeMethods.SetCapture(_hwnd);
            InvalidateWindow();
        }
    }

    private void HandleLButtonUp(nint lParam)
    {
        if (NativeMethods.GetCapture() == _hwnd)
        {
            _ = NativeMethods.ReleaseCapture();
        }

        int x = unchecked((short)(lParam & 0xFFFF));
        int y = unchecked((short)((lParam >> 16) & 0xFFFF));
        HitId released = HitTest(x, y);
        HitId wasPressed = _pressedId;
        _pressedId = HitId.None;
        InvalidateWindow();

        if (released != HitId.None && released == wasPressed)
        {
            InvokeHitAction(released);
        }
    }

    private void HandleKeyDown(int vk)
    {
        const int VkReturn = 0x0D;
        const int VkEscape = 0x1B;
        const int VkSpace = 0x20;

        if (vk == VkEscape && !_installing)
        {
            if (_mode is ViewMode.Scope or ViewMode.ProfileInfo || (_mode == ViewMode.Progress && _installResult is { Success: false }))
            {
                _mode = ViewMode.Configure;
                SyncChildVisibility();
                ResizeToFitContent();
                return;
            }
            _ = NativeMethods.PostMessage(_hwnd, WmClose, 0, 0);
            return;
        }

        if (_mode != ViewMode.Configure || _installing)
        {
            return;
        }

        if (vk == VkSpace && !_enterpriseTabActive)
        {
            ToggleInstallationConsent();
        }
        else if (vk == VkReturn && _acceptRisk && !HasInvalidEnterpriseKey)
        {
            StartInstall(isRepair: false);
        }
    }

    private void InvokeHitAction(HitId id)
    {
        switch (id)
        {
            case HitId.TabPersonal:
                if (_enterpriseTabActive)
                {
                    _enterpriseTabActive = false;
                    SyncChildVisibility();
                    ResizeToFitContent();
                }
                break;

            case HitId.TabEnterprise:
                if (!_enterpriseTabActive)
                {
                    _enterpriseTabActive = true;
                    SyncChildVisibility();
                    ResizeToFitContent();
                }
                break;

            case HitId.CardFull:
                SelectPersonalMode(SetupInstallMode.Complete);
                break;

            case HitId.CardPartial:
                SelectPersonalMode(SetupInstallMode.Light);
                break;

            case HitId.CardSlim:
                SelectPersonalMode(SetupInstallMode.Slim);
                break;

            case HitId.CardCustom:
                SelectPersonalMode(SetupInstallMode.Optional);
                break;

            case HitId.InfoFull:
                ShowProfileInfo(SetupInstallMode.Complete);
                break;

            case HitId.InfoPartial:
                ShowProfileInfo(SetupInstallMode.Light);
                break;

            case HitId.InfoSlim:
                ShowProfileInfo(SetupInstallMode.Slim);
                break;

            case HitId.InfoCustom:
                ShowProfileInfo(SetupInstallMode.Optional);
                break;

            case HitId.InfoEnterprise:
                ShowProfileInfo(SetupInstallMode.Enterprise);
                break;

            case HitId.BackFromInfoBtn:
            case HitId.BackFromScopeBtn:
            case HitId.BackAfterErrorBtn:
                _mode = ViewMode.Configure;
                SyncChildVisibility();
                ResizeToFitContent();
                break;

            case HitId.SelectInfoProfileBtn:
                _mode = ViewMode.Configure;
                if (_infoProfileMode == SetupInstallMode.Enterprise)
                {
                    _enterpriseTabActive = true;
                }
                else
                {
                    _enterpriseTabActive = false;
                    SelectPersonalMode(_infoProfileMode);
                }
                SyncChildVisibility();
                ResizeToFitContent();
                break;

            case HitId.ScaleCompact:
                ApplyUserScale(1.0);
                break;

            case HitId.ScaleComfortable:
                ApplyUserScale(1.15);
                break;

            case HitId.ScaleLarge:
                ApplyUserScale(1.30);
                break;

            case HitId.OptFirewallCheck:
                ToggleOptionalComponent(ref _optFirewallShield);
                break;

            case HitId.OptPrivacyCheck:
                ToggleOptionalComponent(ref _optPrivacyShield);
                break;

            case HitId.OptDeviceShieldCheck:
                ToggleOptionalComponent(ref _optDeviceShield);
                break;

            case HitId.OptNeuralCheck:
                ToggleOptionalComponent(ref _optNeuralGuard);
                break;

            case HitId.OptAutostartCheck:
                ToggleOptionalComponent(ref _optAutostartAndFeed);
                break;

            case HitId.OptHooksCheck:
                ToggleOptionalComponent(ref _optAgentHooks);
                break;

            case HitId.OptBlackboxCheck:
                ToggleOptionalComponent(ref _optBlackbox, isBlackboxToggle: true);
                ResizeToFitContent();
                break;

            case HitId.OptDkgCheck:
                ToggleOptionalComponent(ref _optDkg);
                ResizeToFitContent();
                break;

            case HitId.AdvancedLegacyToggle:
                _showAdvancedLegacy = !(_showAdvancedLegacy || _optBlackbox || _optDkg);
                if (!_showAdvancedLegacy)
                {
                    _optBlackbox = false;
                    _optDkg = false;
                    _allowManualThreatSharing = false;
                    _enableAutomaticThreatSharing = false;
                }
                ResizeToFitContent();
                break;

            case HitId.EntLoadLicenseBtn:
                BrowseAndLoadLicenseFile();
                break;

            case HitId.EntClearLicenseBtn:
                SetLicenseEditText(string.Empty, null);
                break;

            case HitId.EntLoadPolicyBtn:
                BrowseAndLoadPolicyFile();
                break;

            case HitId.EntClearPolicyBtn:
                _enterprisePolicyPath = null;
                InvalidateWindow();
                break;

            case HitId.EntHardenedPresetCheck:
                _entHardenedPreset = !_entHardenedPreset;
                InvalidateWindow();
                break;

            case HitId.EntStrictOfflineCheck:
                _entStrictOffline = !_entStrictOffline;
                InvalidateWindow();
                break;

            case HitId.WriteScopeLink:
            case HitId.ViewScopeBtn:
                _mode = ViewMode.Scope;
                SyncChildVisibility();
                ResizeToFitContent();
                break;

            case HitId.BrowseInstallDirBtn:
                BrowseInstallDirectory();
                break;

            case HitId.ShortcutCheck:
                _createShortcut = !_createShortcut;
                InvalidateWindow();
                break;

            case HitId.LaunchCheck:
                _startAfterInstall = !_startAfterInstall;
                InvalidateWindow();
                break;

            case HitId.AgreeRow:
                ToggleInstallationConsent();
                break;

            case HitId.AutoShareRow:
                if (_optBlackbox)
                {
                    _enableAutomaticThreatSharing = !_enableAutomaticThreatSharing;
                    _allowManualThreatSharing = _enableAutomaticThreatSharing;
                    InvalidateWindow();
                }
                break;

            case HitId.OpenLockTierBtn:
                LaunchInstalledLockTier();
                break;

            case HitId.RepairBtn:
                var repairLabel = SetupProfileCatalog.Get(ActiveInstallMode).Name;
                int repairAns = NativeMethods.MessageBox(
                    _hwnd,
                    $"Repair LockTier at {_installDir} using {repairLabel}?",
                    "LockTier Setup — Repair",
                    MbYesNo | MbIconQuestion);
                if (repairAns == IdYes)
                {
                    StartInstall(isRepair: true);
                }
                break;

            case HitId.UninstallBtn:
                int unAns = NativeMethods.MessageBox(
                    _hwnd,
                    $"Uninstall LockTier from {_installDir}?\n\n" +
                    "This closes LockTier, removes the Windows service, LockTier:: firewall rules, agent hooks, Neural sidecar, Start Menu shortcut and autostart entry.\n\n" +
                    "Also delete saved LockTier history, quarantine vault, policy and per-user settings?\n" +
                    "  • Yes = Uninstall AND delete all LockTier data folders\n" +
                    "  • No = Uninstall application but keep saved history/settings\n" +
                    "  • Cancel = Do not uninstall",
                    "LockTier Setup — Uninstall",
                    MbYesNoCancel | MbIconWarning);
                if (unAns == IdYes || unAns == IdNo)
                {
                    if (!EnsureLockTierClosedForSetup("uninstall", autoClose: true))
                    {
                        return;
                    }

                    StartUninstall(removeData: unAns == IdYes);
                }
                break;

            case HitId.InstallBtn:
                if (_acceptRisk && !HasInvalidEnterpriseKey)
                {
                    StartInstall(isRepair: false);
                }
                break;

            case HitId.CloseBtn:
                if (!_installing)
                {
                    _ = NativeMethods.PostMessage(_hwnd, WmClose, 0, 0);
                }
                break;
        }
    }

    private void BrowseInstallDirectory()
    {
        var chosen = SetupFolderPicker.PickFolder(_hwnd, "Choose LockTier Installation Folder", _installDir);
        if (string.IsNullOrWhiteSpace(chosen))
        {
            return;
        }

        var normalized = SetupInstaller.NormalizeChosenInstallDir(chosen, out var error);
        if (normalized is null)
        {
            _ = NativeMethods.MessageBox(
                _hwnd,
                error ?? "The selected folder cannot be used for installation.",
                "LockTier Setup — Invalid Folder",
                MbOk | MbIconWarning);
            return;
        }

        _installDir = normalized;
        RefreshExistingState();
        ResizeToFitContent();
    }

    private void ShowProfileInfo(SetupInstallMode mode)
    {
        _infoProfileMode = mode;
        _mode = ViewMode.ProfileInfo;
        SyncChildVisibility();
        ResizeToFitContent();
    }

    private void BrowseAndLoadLicenseFile()
    {
        var path = ShowOpenFileDialog("Select LockTier Enterprise License", "License Files (*.lic;*.key;*.txt)\0*.lic;*.key;*.txt\0All Files (*.*)\0*.*\0\0");
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            return;
        }

        try
        {
            var raw = File.ReadAllText(path, Encoding.UTF8).Trim();
            SetLicenseEditText(raw, Path.GetFileName(path));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _ = NativeMethods.MessageBox(_hwnd, "Could not read license file: " + ex.Message, "LockTier Setup", MbOk | MbIconError);
        }
    }

    private void BrowseAndLoadPolicyFile()
    {
        var path = ShowOpenFileDialog("Select Enterprise Managed Policy JSON", "JSON Policy (*.json)\0*.json\0All Files (*.*)\0*.*\0\0");
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            return;
        }

        try
        {
            var raw = File.ReadAllText(path, Encoding.UTF8);
            using (System.Text.Json.JsonDocument.Parse(raw)) { }
            _enterprisePolicyPath = path;
            InvalidateWindow();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            _ = NativeMethods.MessageBox(_hwnd, "Invalid managed-policy.json: " + ex.Message, "LockTier Setup", MbOk | MbIconError);
        }
    }

    private string? ShowOpenFileDialog(string title, string filter)
    {
        const int maxChars = 1024;
        var buffer = Marshal.AllocHGlobal(maxChars * 2);
        try
        {
            Marshal.WriteInt16(buffer, 0);
            var ofn = new OPENFILENAMEW
            {
                lStructSize = (uint)Marshal.SizeOf<OPENFILENAMEW>(),
                hwndOwner = _hwnd,
                lpstrFilter = filter,
                lpstrFile = buffer,
                nMaxFile = maxChars,
                lpstrTitle = title,
                Flags = 0x00001000 | 0x00000800 | 0x00000008, // OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR
            };
            return NativeMethods.GetOpenFileName(ref ofn) ? Marshal.PtrToStringUni(buffer) : null;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private bool EnsureLockTierClosedForSetup(string actionLabel, bool autoClose = false)
    {
        var running = SetupProcessCloser.DesktopProcessNames
            .SelectMany(Process.GetProcessesByName)
            .ToArray();
        var hasRunning = running.Length > 0;
        foreach (var proc in running) proc.Dispose();

        if (!hasRunning) return true;

        if (!autoClose)
        {
            int ans = NativeMethods.MessageBox(
                _hwnd,
                $"LockTier is currently running.\n\nClose LockTier now so Setup can {actionLabel}?",
                "LockTier Setup",
                MbYesNo | MbIconQuestion);
            if (ans != IdYes) return false;
        }

        if (!SetupProcessCloser.CloseDesktopProcesses(report: null))
        {
            _ = NativeMethods.MessageBox(
                _hwnd,
                "LockTier is still running and could not be closed automatically.\n\nRight-click the LockTier tray icon, choose Exit, then try again.",
                "LockTier Setup",
                MbOk | MbIconWarning);
            return false;
        }

        return true;
    }

    private int CountSelectedComponents() =>
        (_optFirewallShield ? 1 : 0) +
        (_optPrivacyShield ? 1 : 0) +
        (_optDeviceShield ? 1 : 0) +
        (_optNeuralGuard ? 1 : 0) +
        (_optAutostartAndFeed ? 1 : 0) +
        (_optAgentHooks ? 1 : 0) +
        (_optBlackbox ? 1 : 0) +
        (_optDkg ? 1 : 0);

    private void SelectPersonalMode(SetupInstallMode mode)
    {
        var wasCustom = _personalMode == SetupInstallMode.Optional;
        var hadBlackbox = _optBlackbox;
        _personalMode = mode;

        if (mode == SetupInstallMode.Complete)
        {
            _optFirewallShield = true;
            _optPrivacyShield = true;
            _optDeviceShield = true;
            _optNeuralGuard = true;
            _optAutostartAndFeed = true;
            _optBlackbox = false;
            _optDkg = false;
            _optAgentHooks = true;
        }
        else if (mode is SetupInstallMode.Light or SetupInstallMode.Slim)
        {
            _optFirewallShield = true;
            _optPrivacyShield = true;
            _optDeviceShield = true;
            _optNeuralGuard = true;
            _optAutostartAndFeed = true;
            _optBlackbox = false;
            _optDkg = false;
            _optAgentHooks = false;
        }

        if (!hadBlackbox && _optBlackbox)
        {
            _acceptRisk = false;
            _allowManualThreatSharing = false;
            _enableAutomaticThreatSharing = false;
        }
        else if (!_optBlackbox)
        {
            _allowManualThreatSharing = false;
            _enableAutomaticThreatSharing = false;
        }

        if (wasCustom != (mode == SetupInstallMode.Optional))
        {
            ResizeToFitContent();
        }
        else
        {
            InvalidateWindow();
        }
    }

    private void ToggleOptionalComponent(ref bool flag, bool isBlackboxToggle = false)
    {
        var hadBlackbox = _optBlackbox;
        flag = !flag;
        _personalMode = SetupInstallMode.Optional;

        if (isBlackboxToggle && !hadBlackbox && _optBlackbox)
        {
            _acceptRisk = false;
            _allowManualThreatSharing = false;
            _enableAutomaticThreatSharing = false;
        }
        else if (!_optBlackbox)
        {
            _allowManualThreatSharing = false;
            _enableAutomaticThreatSharing = false;
        }

        InvalidateWindow();
    }

    private void ToggleInstallationConsent()
    {
        _acceptRisk = !_acceptRisk;
        InvalidateWindow();
    }

    private void StartInstall(bool isRepair)
    {
        if (_installing || (!isRepair && (!_acceptRisk || HasInvalidEnterpriseKey)))
        {
            return;
        }

        var isUpdate = !isRepair && _existing.Exists;
        if (!EnsureLockTierClosedForSetup(
            isRepair ? "repair" : isUpdate ? "update" : "install",
            autoClose: true))
        {
            return;
        }

        _lastOperationWasUninstall = false;
        _lastOperationWasRepair = isRepair;
        _installResult = null;
        _currentStepText = _existing.Exists
            ? "Preparing clean binary update (preserving user history)..."
            : "Extracting installation payload...";

        var activeMode = ActiveInstallMode;
        BeginProgressMode();

        var options = _initialOptions with
        {
            InstallDir = _installDir,
            CreateShortcut = _createShortcut,
            StartAfterInstall = _startAfterInstall,
            CompleteInstallation = activeMode is SetupInstallMode.Complete or SetupInstallMode.Enterprise,
            Mode = activeMode,
            EnableFirewallShield = activeMode == SetupInstallMode.Optional ? _optFirewallShield : true,
            EnablePrivacyShield = activeMode == SetupInstallMode.Optional ? _optPrivacyShield : true,
            EnableDeviceShield = activeMode == SetupInstallMode.Optional ? _optDeviceShield : true,
            EnableNeuralGuard = activeMode == SetupInstallMode.Optional ? _optNeuralGuard : true,
            EnableAutostartAndFeed = activeMode == SetupInstallMode.Optional ? _optAutostartAndFeed : true,
            InstallBlackbox = activeMode == SetupInstallMode.Optional && _optBlackbox,
            InstallDkg = activeMode == SetupInstallMode.Optional && _optDkg,
            InstallAgentHooks = activeMode is SetupInstallMode.Complete or SetupInstallMode.Enterprise ||
                                (activeMode == SetupInstallMode.Optional && _optAgentHooks),
            AllowManualThreatSharing = activeMode == SetupInstallMode.Optional && _optBlackbox &&
                (isRepair ? ThreatSharingConsent.HasConsent() : _allowManualThreatSharing),
            EnableAutomaticThreatSharing = activeMode == SetupInstallMode.Optional && _optBlackbox && !isRepair && _enableAutomaticThreatSharing,
            InlineLicenseKey = _enterpriseTabActive && !string.IsNullOrWhiteSpace(_enterpriseLicenseKey) ? _enterpriseLicenseKey : null,
            LicenseFilePath = null,
            PolicyFilePath = _enterpriseTabActive ? _enterprisePolicyPath : null,
            ApplyEnterpriseHardenedPreset = _enterpriseTabActive && _entHardenedPreset && string.IsNullOrWhiteSpace(_enterprisePolicyPath),
            ForceStrictOfflinePreset = _enterpriseTabActive && _entStrictOffline,
        };

        var progress = new NativeLogProgress(message =>
        {
            _logQueue.Enqueue(message);
            _ = NativeMethods.PostMessage(_hwnd, WmAppLog, 0, 0);
        });

        _ = Task.Run(async () =>
        {
            try
            {
                _installResult = await SetupInstaller
                    .InstallAsync(options, progress, CancellationToken.None)
                    .ConfigureAwait(false);
            }
#pragma warning disable CA1031
            catch (Exception exception)
#pragma warning restore CA1031
            {
                _installResult = new SetupInstallResult(false, "Installation failed: " + exception.Message, []);
            }
            finally
            {
                _ = NativeMethods.PostMessage(_hwnd, WmAppDone, 0, 0);
            }
        });
    }

    private void StartUninstall(bool removeData = false)
    {
        if (_installing) return;

        _lastOperationWasUninstall = true;
        _lastOperationWasRepair = false;
        _installResult = null;
        _currentStepText = "Stopping services and removing LockTier...";

        BeginProgressMode();

        var progress = new NativeLogProgress(message =>
        {
            _logQueue.Enqueue(message);
            _ = NativeMethods.PostMessage(_hwnd, WmAppLog, 0, 0);
        });

        var uninstallOptions = _initialOptions with
        {
            InstallDir = _installDir,
            RemoveData = removeData || _initialOptions.RemoveData,
        };

        _ = Task.Run(async () =>
        {
            try
            {
                _installResult = await SetupInstaller
                    .UninstallAsync(uninstallOptions, progress, CancellationToken.None)
                    .ConfigureAwait(false);
            }
#pragma warning disable CA1031
            catch (Exception exception)
#pragma warning restore CA1031
            {
                _installResult = new SetupInstallResult(false, "Uninstall failed: " + exception.Message, []);
            }
            finally
            {
                _ = NativeMethods.PostMessage(_hwnd, WmAppDone, 0, 0);
            }
        });
    }

    private void BeginProgressMode()
    {
        _installing = true;
        _hoverId = HitId.None;
        _pressedId = HitId.None;
        _mode = ViewMode.Progress;
        SyncChildVisibility();
        ResizeToFitContent();
        _ = NativeMethods.SetWindowText(_hLogEdit, string.Empty);
        _opClock.Restart();
        _ = NativeMethods.SetTimer(_hwnd, AnimTimerId, 33, nint.Zero);
        InvalidateWindow();
    }

    private void DrainLogQueue()
    {
        if (!_logQueue.TryDequeue(out var first)) return;

        var lines = new List<string> { first };
        while (_logQueue.TryDequeue(out var next)) lines.Add(next);

        string latest = lines[^1];
        if (latest.StartsWith('[') && latest.IndexOf(']') is int bracket && bracket > 0 && bracket + 2 < latest.Length)
        {
            latest = latest[(bracket + 2)..];
        }
        _currentStepText = latest;

        string text = string.Join("\r\n", lines) + "\r\n";
        _ = NativeMethods.SendMessage(_hLogEdit, EmSetSel, -1, -1);
        _ = NativeMethods.SendMessageText(_hLogEdit, EmReplaceSel, 0, text);
        _ = NativeMethods.SendMessage(_hLogEdit, EmScrollCaret, 0, 0);
        InvalidateWindow();
    }

    private void FinishOperation()
    {
        DrainLogQueue();
        _installing = false;
        _opClock.Stop();
        _ = NativeMethods.KillTimer(_hwnd, AnimTimerId);

        var result = _installResult;
        RefreshExistingState();

        if (_lastOperationWasUninstall)
        {
            InvalidateWindow();
            if (result is { Success: true })
            {
                string body = string.IsNullOrWhiteSpace(result.Warning)
                    ? result.Message
                    : $"{result.Message}\n\n{result.Warning}";
                _ = NativeMethods.MessageBox(_hwnd, body, "LockTier Setup", MbOk | (string.IsNullOrWhiteSpace(result.Warning) ? MbIconInformation : MbIconWarning));
            }
            else
            {
                _ = NativeMethods.MessageBox(_hwnd, result?.Message ?? "Uninstall failed.", "LockTier Setup failed", MbOk | MbIconError);
            }
            return;
        }

        if (result is { Success: true })
        {
            _currentStepText = result.PartialSuccess ? "Completed with warnings." : "Completed.";
            InvalidateWindow();

            if (!_lastOperationWasRepair && !result.PartialSuccess && _startAfterInstall)
            {
                _ = NativeMethods.PostMessage(_hwnd, WmClose, 0, 0);
                return;
            }

            string body = string.IsNullOrWhiteSpace(result.Warning)
                ? result.Message
                : $"{result.Message}\n\n{result.Warning}";
            uint icon = result.PartialSuccess || !string.IsNullOrWhiteSpace(result.Warning)
                ? MbIconWarning
                : MbIconInformation;
            _ = NativeMethods.MessageBox(_hwnd, body, "LockTier Setup", MbOk | icon);
            return;
        }

        _currentStepText = result?.Message ?? "Operation failed.";
        InvalidateWindow();
    }

    private void LaunchInstalledLockTier()
    {
        string desktopTarget = Path.Combine(_installDir, "LockTier.Desktop.exe");
        if (!File.Exists(desktopTarget))
        {
            _ = NativeMethods.MessageBox(_hwnd, "LockTier.Desktop.exe was not found in the install directory.", "LockTier Setup", MbOk | MbIconError);
            return;
        }

        try
        {
            using var started = Process.Start(new ProcessStartInfo(desktopTarget)
            {
                UseShellExecute = true,
                WorkingDirectory = _installDir,
            });
        }
        catch (Exception exception) when (exception is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            _ = NativeMethods.MessageBox(_hwnd, "Could not launch LockTier: " + exception.Message, "LockTier Setup", MbOk | MbIconError);
        }
    }

    private void InvalidateWindow()
    {
        if (_hwnd != nint.Zero)
        {
            _ = NativeMethods.InvalidateRect(_hwnd, nint.Zero, false);
        }
    }

    private static string ReadSetupVersion()
    {
        var attr = typeof(SetupNativeWindow).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(attr))
        {
            int plus = attr.IndexOf('+');
            return plus > 0 ? attr[..plus] : attr;
        }

        return typeof(SetupNativeWindow).Assembly.GetName().Version?.ToString(3) ?? "1.3.1";
    }

    private void TryApplyDarkScrollbar(nint hCtrl)
    {
        if (hCtrl == nint.Zero) return;
        try
        {
            _ = NativeMethods.SetWindowTheme(hCtrl, _palette.IsDark ? "DarkMode_Explorer" : "Explorer", null);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
        }
    }

    private int S(double logicalPx) => (int)Math.Round(logicalPx * _scale);

    private static void DeleteGdiObject(ref nint handle)
    {
        if (handle != nint.Zero)
        {
            _ = NativeMethods.DeleteObject(handle);
            handle = nint.Zero;
        }
    }

    private sealed class NativeLogProgress(Action<string> callback) : IProgress<string>
    {
        public void Report(string value) => callback(value);
    }

    private const string WriteScopeText =
        "%LOCALAPPDATA%\\Programs\\LockTier\\ (application binaries, LockTier.Desktop.exe, LockTier.Service.exe, locktier-neurald.exe, onnxruntime.dll)\r\n" +
        "%LOCALAPPDATA%\\LockTier\\ (preserved across updates: history, quarantine vault, firewall rules, privacy settings, neural models, install-profile.json)\r\n" +
        "%ProgramData%\\LockTier\\protection.json, privacy-shield.json, license.key & managed-policy.json\r\n" +
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run: LockTier (optional autostart)\r\n" +
        "Windows service: LockTier Service (LocalSystem)\r\n" +
        "\r\n[Full / Enterprise only — skipped in Partial & Slim]\r\n" +
        "%USERPROFILE%\\.config\\opencode\\plugins\\locktier-blackbox.ts\r\n" +
        "%USERPROFILE%\\.codex\\hooks.json, .claude\\settings.json, .cursor\\hooks.json, .copilot\\hooks\\locktier.json\r\n" +
        "%USERPROFILE%\\.gemini\\settings.json, .codeium\\windsurf\\hooks.json, Documents\\Cline\\Hooks\\PreToolUse.py";

    private delegate nint WndProcDelegate(nint hwnd, uint msg, nint wParam, nint lParam);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WNDCLASSEXW
    {
        public uint cbSize;
        public uint style;
        public nint lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public nint hInstance;
        public nint hIcon;
        public nint hCursor;
        public nint hbrBackground;
        public string? lpszMenuName;
        public string lpszClassName;
        public nint hIconSm;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PAINTSTRUCT
    {
        public nint hdc;
        public int fErase;
        public RECT rcPaint;
        public int fRestore;
        public int fIncUpdate;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
        public byte[]? rgbReserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MSG
    {
        public nint hwnd;
        public uint message;
        public nint wParam;
        public nint lParam;
        public uint time;
        public int ptX;
        public int ptY;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct INITCOMMONCONTROLSEX
    {
        public uint dwSize;
        public uint dwICC;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TRACKMOUSEEVENT
    {
        public uint cbSize;
        public uint dwFlags;
        public nint hwndTrack;
        public uint dwHoverTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct OPENFILENAMEW
    {
        public uint lStructSize;
        public nint hwndOwner;
        public nint hInstance;
        public string? lpstrFilter;
        public string? lpstrCustomFilter;
        public uint nMaxCustFilter;
        public uint nFilterIndex;
        public nint lpstrFile;
        public uint nMaxFile;
        public string? lpstrFileTitle;
        public uint nMaxFileTitle;
        public string? lpstrInitialDir;
        public string? lpstrTitle;
        public uint Flags;
        public ushort nFileOffset;
        public ushort nFileExtension;
        public string? lpstrDefExt;
        public nint lCustData;
        public nint lpfnHook;
        public string? lpTemplateName;
        public nint pvReserved;
        public uint dwReserved;
        public uint FlagsEx;
    }

    private static class NativeMethods
    {
        [DllImport("comctl32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool InitCommonControlsEx(in INITCOMMONCONTROLSEX iccex);

        [DllImport("comdlg32.dll", EntryPoint = "GetOpenFileNameW", CharSet = CharSet.Unicode, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetOpenFileName(ref OPENFILENAMEW lpofn);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern nint GetModuleHandle(string? lpModuleName);

        [DllImport("user32.dll", EntryPoint = "RegisterClassExW", CharSet = CharSet.Unicode, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern ushort RegisterClassEx(ref WNDCLASSEXW lpwcx);

        [DllImport("user32.dll", EntryPoint = "CreateWindowExW", CharSet = CharSet.Unicode, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern nint CreateWindowEx(
            uint dwExStyle, string lpClassName, string lpWindowName, uint dwStyle,
            int x, int y, int nWidth, int nHeight,
            nint hWndParent, nint hMenu, nint hInstance, nint lpParam);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool AdjustWindowRectEx(ref RECT lpRect, uint dwStyle, [MarshalAs(UnmanagedType.Bool)] bool bMenu, uint dwExStyle);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetWindowRect(nint hWnd, out RECT lpRect);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetWindowPos(nint hWnd, nint hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool MoveWindow(
            nint hWnd, int X, int Y, int nWidth, int nHeight, [MarshalAs(UnmanagedType.Bool)] bool bRepaint);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool ShowWindow(nint hWnd, int nCmdShow);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool UpdateWindow(nint hWnd);

        [DllImport("user32.dll", EntryPoint = "DefWindowProcW")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern nint DefWindowProc(nint hWnd, uint msg, nint wParam, nint lParam);

        [DllImport("user32.dll", EntryPoint = "GetMessageW")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern int GetMessage(out MSG lpMsg, nint hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool TranslateMessage(in MSG lpMsg);

        [DllImport("user32.dll", EntryPoint = "DispatchMessageW")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern nint DispatchMessage(in MSG lpMsg);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern void PostQuitMessage(int nExitCode);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool DestroyWindow(nint hWnd);

        [DllImport("user32.dll", EntryPoint = "SendMessageW")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern nint SendMessage(nint hWnd, uint msg, nint wParam, nint lParam);

        [DllImport("user32.dll", EntryPoint = "SendMessageW", CharSet = CharSet.Unicode)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern nint SendMessageText(nint hWnd, uint msg, nint wParam, string lParam);

        [DllImport("user32.dll", EntryPoint = "PostMessageW")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool PostMessage(nint hWnd, uint msg, nint wParam, nint lParam);

        [DllImport("user32.dll", EntryPoint = "SetWindowTextW", CharSet = CharSet.Unicode)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetWindowText(nint hWnd, string lpString);

        [DllImport("user32.dll", EntryPoint = "GetWindowTextLengthW")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern int GetWindowTextLength(nint hWnd);

        [DllImport("user32.dll", EntryPoint = "GetWindowTextW", CharSet = CharSet.Unicode)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern int GetWindowText(nint hWnd, [Out] char[] lpString, int nMaxCount);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool InvalidateRect(nint hWnd, nint lpRect, [MarshalAs(UnmanagedType.Bool)] bool bErase);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetClientRect(nint hWnd, out RECT lpRect);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern nint BeginPaint(nint hWnd, out PAINTSTRUCT lpPaint);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool EndPaint(nint hWnd, ref PAINTSTRUCT lpPaint);

        [DllImport("user32.dll", EntryPoint = "LoadCursorW")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern nint LoadCursor(nint hInstance, int lpCursorName);

        [DllImport("user32.dll", EntryPoint = "LoadIconW")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern nint LoadIcon(nint hInstance, nint lpIconName);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern nint SetCursor(nint hCursor);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool TrackMouseEvent(ref TRACKMOUSEEVENT lpEventTrack);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern nint SetCapture(nint hWnd);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern nint GetCapture();

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool ReleaseCapture();

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern nuint SetTimer(nint hWnd, nuint nIDEvent, uint uElapse, nint lpTimerFunc);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool KillTimer(nint hWnd, nuint uIDEvent);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern uint GetDpiForSystem();

        [DllImport("user32.dll", EntryPoint = "SystemParametersInfoW")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SystemParametersInfo(uint uiAction, uint uiParam, out RECT pvParam, uint fWinIni);

        [DllImport("user32.dll", EntryPoint = "MessageBoxW", CharSet = CharSet.Unicode)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern int MessageBox(nint hWnd, string lpText, string lpCaption, uint uType);

        [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern int SetWindowTheme(nint hwnd, string? pszSubAppName, string? pszSubIdList);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern nint GetDC(nint hWnd);

        [DllImport("user32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern int ReleaseDC(nint hWnd, nint hDC);

        [DllImport("gdi32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern nint CreateSolidBrush(int color);

        [DllImport("gdi32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern nint CreateCompatibleDC(nint hdc);

        [DllImport("gdi32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool DeleteDC(nint hdc);

        [DllImport("gdi32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern nint CreateCompatibleBitmap(nint hdc, int cx, int cy);

        [DllImport("gdi32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern nint SelectObject(nint hdc, nint h);

        [DllImport("gdi32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool DeleteObject(nint ho);

        [DllImport("gdi32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool BitBlt(
            nint hdc, int x, int y, int cx, int cy, nint hdcSrc, int x1, int y1, uint rop);

        [DllImport("gdi32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern int SetTextColor(nint hdc, int color);

        [DllImport("gdi32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern int SetBkColor(nint hdc, int color);

        [DllImport("gdi32.dll", EntryPoint = "CreateFontW", CharSet = CharSet.Unicode)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern nint CreateFont(
            int cHeight, int cWidth, int cEscapement, int cOrientation, int cWeight,
            uint bItalic, uint bUnderline, uint bStrikeOut, uint iCharSet,
            uint iOutPrecision, uint iClipPrecision, uint iQuality, uint iPitchAndFamily, string pszFaceName);

        [DllImport("dwmapi.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        public static extern int DwmSetWindowAttribute(nint hwnd, int dwAttribute, ref int pvAttribute, int cbAttribute);
    }
}
