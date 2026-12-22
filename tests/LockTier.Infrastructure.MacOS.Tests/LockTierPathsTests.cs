// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts;
using LockTier.Contracts.Ipc;

namespace LockTier.Infrastructure.MacOS.Tests;

public sealed class LockTierPathsTests
{
    [Fact]
    public void MachineDataDirectoryIsPerPlatform()
    {
        Assert.Equal(
            Path.Combine(@"C:\ProgramData", "LockTier"),
            LockTierPaths.MachineDataDirectoryFor(LockTierPlatform.Windows, @"C:\ProgramData"));
        Assert.Equal(
            "/Library/Application Support/LockTier",
            LockTierPaths.MachineDataDirectoryFor(LockTierPlatform.MacOS, "/usr/share"));
        Assert.Equal("/var/lib/locktier", LockTierPaths.MachineDataDirectoryFor(LockTierPlatform.Linux, "/usr/share"));
    }

    [Theory]
    [InlineData(LockTierPlatform.Windows, false, null, 0u, true)]
    [InlineData(LockTierPlatform.Windows, true, "1", 0u, false)]
    [InlineData(LockTierPlatform.MacOS, true, "1", 501u, true)]
    [InlineData(LockTierPlatform.MacOS, true, null, 0u, true)]
    [InlineData(LockTierPlatform.MacOS, true, null, 501u, false)]
    [InlineData(LockTierPlatform.MacOS, false, "0", 501u, false)]
    [InlineData(LockTierPlatform.Linux, true, " 1 ", 1000u, true)]
    public void ServiceDetectionFollowsPlatformRules(
        LockTierPlatform platform,
        bool userInteractive,
        string? variable,
        uint euid,
        bool expected) =>
        Assert.Equal(expected, LockTierPaths.IsServiceProcessFor(platform, userInteractive, variable, euid));

    [Fact]
    public void IpcEndpointIsPipeNameOnWindowsAndSocketOnUnix()
    {
        Assert.Equal(IpcPipe.Name, IpcPipe.EndpointFor(true, "/tmp/ignored.sock"));
        Assert.Equal(IpcPipe.UnixSocketPath, IpcPipe.EndpointFor(false, null));
        Assert.Equal("/tmp/x.sock", IpcPipe.EndpointFor(false, " /tmp/x.sock "));
    }

    [Fact]
    public void ServicePrivateDataIsMachineRootOnlyForUnixService()
    {
        const string local = "/home/u/.local/share";
        const string machine = "/Library/Application Support/LockTier";

        Assert.Equal(machine, LockTierPaths.ServicePrivateDataDirectoryFor(LockTierPlatform.MacOS, true, local, machine));
        Assert.Equal(Path.Combine(local, "LockTier"), LockTierPaths.ServicePrivateDataDirectoryFor(LockTierPlatform.MacOS, false, local, machine));
        Assert.Equal(machine, LockTierPaths.ServicePrivateDataDirectoryFor(LockTierPlatform.Linux, true, local, machine));

        // Windows keeps the service account's own LocalAppData even as a service.
        Assert.Equal(Path.Combine(local, "LockTier"), LockTierPaths.ServicePrivateDataDirectoryFor(LockTierPlatform.Windows, true, local, machine));
    }

    [Fact]
    public void MacServicePathsFollowTheContract()
    {
        var paths = new MacServicePaths("/Library/Application Support/LockTier", "/var/run/locktier", "/var/run/locktier/locktier.sock");
        Assert.Equal("/Library/Application Support/LockTier/filter/rules.json", paths.RulesFile);
        Assert.Equal("/Library/Application Support/LockTier/filter/managed-rules.json", paths.ManagedRulesFile);
        Assert.Equal("/var/run/locktier/filter.sock", paths.FilterSocketPath);
    }
}
