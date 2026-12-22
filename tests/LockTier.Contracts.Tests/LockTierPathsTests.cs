// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts;
using Xunit;

namespace LockTier.Contracts.Tests;

public sealed class LockTierPathsTests
{
    [Fact]
    public void MachineDataDirectoryIsPerPlatform()
    {
        Assert.Equal(
            Path.Combine(@"C:\ProgramData", "LockTier"),
            LockTierPaths.MachineDataDirectoryFor(LockTierPlatform.Windows, @"C:\ProgramData"));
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
}
