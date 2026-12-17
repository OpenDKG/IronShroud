// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using Ironshroud.UI.Avalonia;
using Xunit;

namespace Ironshroud.UI.Avalonia.Tests;

public sealed class ShieldProcessFilterTests
{
    [Fact]
    public void Ironshroud_own_install_and_module_paths_are_never_prompted()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);

        Assert.True(ShieldProcessFilter.IsIgnored(
            Path.Combine(local, "Programs", "Ironshroud", "Ironshroud.Desktop.exe")));
        Assert.True(ShieldProcessFilter.IsIgnored(
            Path.Combine(local, "Ironshroud", "modules", "blackbox", "agent-blackbox", "node.exe")));

        // Program Files exists only on Windows (the folder paths are empty elsewhere).
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        Assert.True(ShieldProcessFilter.IsIgnored(
            Path.Combine(programFiles, "Ironshroud", "Service", "Ironshroud.Service.exe")));
        Assert.True(ShieldProcessFilter.IsIgnored(
            Path.Combine(programFilesX86, "Ironshroud", "Ironshroud.Desktop.exe")));
    }

    [Fact]
    public void Linux_package_bundle_and_daemon_image_are_never_prompted()
    {
        Assert.True(ShieldProcessFilter.IsLinuxOwnPath("/usr/lib/ironshroud-firewall/Ironshroud.Desktop.Avalonia.Linux"));
        Assert.True(ShieldProcessFilter.IsLinuxOwnPath("/usr/lib/ironshroud-firewall/ironshroudd/ironshroudd"));
        Assert.True(ShieldProcessFilter.IsLinuxOwnPath("/usr/libexec/ironshroud/ironshroudd"));
        Assert.False(ShieldProcessFilter.IsLinuxOwnPath("/usr/lib/ironshroud-firewall-other/agent"));
        Assert.False(ShieldProcessFilter.IsLinuxOwnPath("/usr/lib/Ironshroud-Firewall/agent"));
        Assert.False(ShieldProcessFilter.IsLinuxOwnPath("/opt/ironshroud/agent"));
        Assert.False(ShieldProcessFilter.IsLinuxOwnPath("/usr/bin/curl"));

        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        Assert.True(ShieldProcessFilter.IsIgnored("/usr/lib/ironshroud-firewall/ironshroudd/ironshroudd"));
        Assert.True(ShieldProcessFilter.IsIgnored("/usr/libexec/ironshroud/ironshroudd"));
        Assert.False(ShieldProcessFilter.IsIgnored("/usr/bin/curl"));
        Assert.False(ShieldProcessFilter.IsIgnored("/usr/lib/ironshroud-firewall-other/agent"));
    }

    [Fact]
    public void Unrelated_user_paths_are_still_asked_about()
    {
        // Do not derive this from LocalApplicationData: on CI the workspace itself can live under
        // %LOCALAPPDATA%\Ironshroud, which would make the path legitimately trusted.
        Assert.False(ShieldProcessFilter.IsIgnored(@"C:\UnrelatedVendor\agent.exe"));
        Assert.False(ShieldProcessFilter.IsIgnored(null));
        Assert.False(ShieldProcessFilter.IsIgnored(string.Empty));
    }

    [Fact]
    public void MacOS_daemon_app_bundle_and_filter_extension_are_never_prompted()
    {
        // The root daemon copy launchd runs (PrivilegedHelperLayout.DaemonPath on the Mac).
        Assert.True(ShieldProcessFilter.IsMacOwnPath("/Library/PrivilegedHelperTools/com.ironshroud.service/ironshroudd", null));
        // The installed bundle, also when another copy of the app is the one running.
        Assert.True(ShieldProcessFilter.IsMacOwnPath("/Applications/Ironshroud.app/Contents/MacOS/Ironshroud", null));
        Assert.True(ShieldProcessFilter.IsMacOwnPath("/Applications/Ironshroud.app/Contents/Resources/service/ironshroudd", null));
        // The running bundle wherever it lives.
        Assert.True(ShieldProcessFilter.IsMacOwnPath("/Users/a/Downloads/Ironshroud.app/Contents/MacOS/Ironshroud", "/Users/a/Downloads/Ironshroud.app"));
        // The activated content-filter system extension.
        Assert.True(ShieldProcessFilter.IsMacOwnPath(
            "/Library/SystemExtensions/0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0/com.ironshroud.firewall.filter.systemextension/Contents/MacOS/com.ironshroud.firewall.filter",
            null));

        Assert.False(ShieldProcessFilter.IsMacOwnPath("/Library/PrivilegedHelperTools/com.other.helper/tool", null));
        Assert.False(ShieldProcessFilter.IsMacOwnPath("/Library/PrivilegedHelperTools/com.ironshroud.service.evil/ironshroudd", null));
        Assert.False(ShieldProcessFilter.IsMacOwnPath("/Applications/Ironshroud.app.evil/Contents/MacOS/x", null));
        Assert.False(ShieldProcessFilter.IsMacOwnPath("/Applications/IronshroudHelper.app/Contents/MacOS/x", null));
        Assert.False(ShieldProcessFilter.IsMacOwnPath("/Users/a/com.ironshroud.firewall.filter.systemextension/Contents/MacOS/x", null));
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
    /// The service enforces the list from Ironshroud.Core, which cannot reference Ironshroud.Presentation;
    /// its copies of the install-layout constants must stay equal to the Presentation ones.
    /// </summary>
    [Fact]
    public void Shared_protected_list_uses_the_presentation_install_layout()
    {
        Assert.Equal(Ironshroud.Presentation.LinuxDaemonLayout.PackagePrefix, Ironshroud.Core.Protection.ProtectedProcesses.LinuxPackagePrefix);
        Assert.Equal(Ironshroud.Presentation.LinuxDaemonLayout.ImageDirectory, Ironshroud.Core.Protection.ProtectedProcesses.LinuxImageDirectory);
        Assert.Equal(Ironshroud.Presentation.MacBundleLayout.DaemonLabel, Ironshroud.Core.Protection.ProtectedProcesses.MacDaemonLabel);
    }

    [Fact]
    public void Process_termination_target_rejects_mismatched_identity_or_invalid_pid()
    {
        var current = System.Diagnostics.Process.GetCurrentProcess();
        var captured = Assert.Single(Ironshroud.Presentation.ProcessTerminationTarget.Capture([current.Id], current.MainModule?.FileName));
        Assert.True(Ironshroud.Presentation.ProcessTerminationTarget.MatchesLiveProcess(current, captured));

        var wrongStart = captured with { StartTimeUtc = captured.StartTimeUtc!.Value.AddMinutes(-5) };
        Assert.False(Ironshroud.Presentation.ProcessTerminationTarget.MatchesLiveProcess(current, wrongStart));

        var wrongPath = captured with { ExpectedPath = @"C:\nonexistent\other.exe" };
        Assert.False(Ironshroud.Presentation.ProcessTerminationTarget.MatchesLiveProcess(current, wrongPath));

        Assert.Empty(Ironshroud.Presentation.ProcessTerminationTarget.Capture([0]));
    }
}
