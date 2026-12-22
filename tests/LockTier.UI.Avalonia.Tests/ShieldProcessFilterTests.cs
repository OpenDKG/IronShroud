// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using LockTier.UI.Avalonia;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class ShieldProcessFilterTests
{
    [Fact]
    public void LockTier_own_install_and_module_paths_are_never_prompted()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

        Assert.True(ShieldProcessFilter.IsIgnored(
            Path.Combine(local, "Programs", "LockTier", "LockTier.Desktop.exe")));
        Assert.True(ShieldProcessFilter.IsIgnored(
            Path.Combine(local, "LockTier", "modules", "blackbox", "agent-blackbox", "node.exe")));

        // Program Files exists only on Windows (the folder paths are empty elsewhere).
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        Assert.True(ShieldProcessFilter.IsIgnored(
            Path.Combine(programFiles, "LockTier", "Service", "LockTier.Service.exe")));
        Assert.True(ShieldProcessFilter.IsIgnored(
            Path.Combine(programFilesX86, "LockTier", "LockTier.Desktop.exe")));
    }

    [Fact]
    public void Linux_package_bundle_and_daemon_image_are_never_prompted()
    {
        Assert.True(ShieldProcessFilter.IsLinuxOwnPath("/usr/lib/locktier-firewall/LockTier.Desktop.Avalonia.Linux"));
        Assert.True(ShieldProcessFilter.IsLinuxOwnPath("/usr/lib/locktier-firewall/locktierd/locktierd"));
        Assert.True(ShieldProcessFilter.IsLinuxOwnPath("/usr/libexec/locktier/locktierd"));
        Assert.False(ShieldProcessFilter.IsLinuxOwnPath("/usr/lib/locktier-firewall-other/agent"));
        Assert.False(ShieldProcessFilter.IsLinuxOwnPath("/usr/lib/LockTier-Firewall/agent"));
        Assert.False(ShieldProcessFilter.IsLinuxOwnPath("/opt/locktier/agent"));
        Assert.False(ShieldProcessFilter.IsLinuxOwnPath("/usr/bin/curl"));

        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        Assert.True(ShieldProcessFilter.IsIgnored("/usr/lib/locktier-firewall/locktierd/locktierd"));
        Assert.True(ShieldProcessFilter.IsIgnored("/usr/libexec/locktier/locktierd"));
        Assert.False(ShieldProcessFilter.IsIgnored("/usr/bin/curl"));
        Assert.False(ShieldProcessFilter.IsIgnored("/usr/lib/locktier-firewall-other/agent"));
    }

    [Fact]
    public void Unrelated_user_paths_are_still_asked_about()
    {
        // Do not derive this from LocalApplicationData: on CI the workspace itself can live under
        // %LOCALAPPDATA%\LockTier, which would make the path legitimately trusted.
        Assert.False(ShieldProcessFilter.IsIgnored(@"C:\UnrelatedVendor\agent.exe"));
        Assert.False(ShieldProcessFilter.IsIgnored(null));
        Assert.False(ShieldProcessFilter.IsIgnored(string.Empty));
    }

    [Fact]
    public void MacOS_daemon_app_bundle_and_filter_extension_are_never_prompted()
    {
        // The root daemon copy launchd runs (PrivilegedHelperLayout.DaemonPath on the Mac).
        Assert.True(ShieldProcessFilter.IsMacOwnPath("/Library/PrivilegedHelperTools/com.locktier.service/locktierd", null));
        // The installed bundle, also when another copy of the app is the one running.
        Assert.True(ShieldProcessFilter.IsMacOwnPath("/Applications/LockTier.app/Contents/MacOS/LockTier", null));
        Assert.True(ShieldProcessFilter.IsMacOwnPath("/Applications/LockTier.app/Contents/Resources/service/locktierd", null));
        // The running bundle wherever it lives.
        Assert.True(ShieldProcessFilter.IsMacOwnPath("/Users/a/Downloads/LockTier.app/Contents/MacOS/LockTier", "/Users/a/Downloads/LockTier.app"));
        // The activated content-filter system extension.
        Assert.True(ShieldProcessFilter.IsMacOwnPath(
            "/Library/SystemExtensions/0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0/com.locktier.firewall.filter.systemextension/Contents/MacOS/com.locktier.firewall.filter",
            null));

        Assert.False(ShieldProcessFilter.IsMacOwnPath("/Library/PrivilegedHelperTools/com.other.helper/tool", null));
        Assert.False(ShieldProcessFilter.IsMacOwnPath("/Library/PrivilegedHelperTools/com.locktier.service.evil/locktierd", null));
        Assert.False(ShieldProcessFilter.IsMacOwnPath("/Applications/LockTier.app.evil/Contents/MacOS/x", null));
        Assert.False(ShieldProcessFilter.IsMacOwnPath("/Applications/LockTierHelper.app/Contents/MacOS/x", null));
        Assert.False(ShieldProcessFilter.IsMacOwnPath("/Users/a/com.locktier.firewall.filter.systemextension/Contents/MacOS/x", null));
        Assert.False(ShieldProcessFilter.IsMacOwnPath("/Library/SystemExtensions/X/com.other.filter.systemextension/Contents/MacOS/x", null));
        Assert.False(ShieldProcessFilter.IsMacOwnPath("/usr/local/bin/curl", null));
    }

    [Fact]
    public void Critical_system_processes_cannot_be_blocked()
    {
        Assert.True(ShieldProcessFilter.IsCriticalSystemProcess("svchost.exe", @"C:\Windows\System32\svchost.exe"));
        Assert.True(ShieldProcessFilter.IsCriticalSystemProcess("lsass", @"C:\Windows\System32\lsass.exe"));
        Assert.True(ShieldProcessFilter.IsCriticalSystemProcess("System", null));
        Assert.True(ShieldProcessFilter.IsCriticalSystemProcess("launchd", "/sbin/launchd"));
        Assert.False(ShieldProcessFilter.IsCriticalSystemProcess("curl.exe", @"C:\Tools\curl.exe"));
    }

    /// <summary>
    /// The service enforces the list from LockTier.Core, which cannot reference LockTier.Presentation;
    /// its copies of the install-layout constants must stay equal to the Presentation ones.
    /// </summary>
    [Fact]
    public void Shared_protected_list_uses_the_presentation_install_layout()
    {
        Assert.Equal(LockTier.Presentation.LinuxDaemonLayout.PackagePrefix, LockTier.Core.Protection.ProtectedProcesses.LinuxPackagePrefix);
        Assert.Equal(LockTier.Presentation.LinuxDaemonLayout.ImageDirectory, LockTier.Core.Protection.ProtectedProcesses.LinuxImageDirectory);
        Assert.Equal(LockTier.Presentation.MacBundleLayout.DaemonLabel, LockTier.Core.Protection.ProtectedProcesses.MacDaemonLabel);
    }

    [Fact]
    public void Process_termination_target_rejects_mismatched_identity_or_invalid_pid()
    {
        var current = System.Diagnostics.Process.GetCurrentProcess();
        var captured = Assert.Single(LockTier.Presentation.ProcessTerminationTarget.Capture([current.Id], current.MainModule?.FileName));
        Assert.True(LockTier.Presentation.ProcessTerminationTarget.MatchesLiveProcess(current, captured));

        var wrongStart = captured with { StartTimeUtc = captured.StartTimeUtc!.Value.AddMinutes(-5) };
        Assert.False(LockTier.Presentation.ProcessTerminationTarget.MatchesLiveProcess(current, wrongStart));

        var wrongPath = captured with { ExpectedPath = @"C:\nonexistent\other.exe" };
        Assert.False(LockTier.Presentation.ProcessTerminationTarget.MatchesLiveProcess(current, wrongPath));

        Assert.Empty(LockTier.Presentation.ProcessTerminationTarget.Capture([0]));
    }
}
