// SPDX-License-Identifier: GPL-3.0-or-later
using Ironshroud.Contracts;
using Ironshroud.Contracts.Ipc;

namespace Ironshroud.Infrastructure.MacOS.Tests;

public sealed class IronshroudPathsTests
{
    [Fact]
    public void MachineDataDirectoryIsPerPlatform()
    {
        Assert.Equal(
            Path.Combine(@"C:\ProgramData", "Ironshroud"),
            IronshroudPaths.MachineDataDirectoryFor(IronshroudPlatform.Windows, @"C:\ProgramData"));
        Assert.Equal(
            "/Library/Application Support/Ironshroud",
            IronshroudPaths.MachineDataDirectoryFor(IronshroudPlatform.MacOS, "/usr/share"));
        Assert.Equal("/var/lib/ironshroud", IronshroudPaths.MachineDataDirectoryFor(IronshroudPlatform.Linux, "/usr/share"));
    }

    [Theory]
    [InlineData(IronshroudPlatform.Windows, false, null, 0u, true)]
    [InlineData(IronshroudPlatform.Windows, true, "1", 0u, false)]
    [InlineData(IronshroudPlatform.MacOS, true, "1", 501u, true)]
    [InlineData(IronshroudPlatform.MacOS, true, null, 0u, true)]
    [InlineData(IronshroudPlatform.MacOS, true, null, 501u, false)]
    [InlineData(IronshroudPlatform.MacOS, false, "0", 501u, false)]
    [InlineData(IronshroudPlatform.Linux, true, " 1 ", 1000u, true)]
    public void ServiceDetectionFollowsPlatformRules(
        IronshroudPlatform platform,
        bool userInteractive,
        string? variable,
        uint euid,
        bool expected) =>
        Assert.Equal(expected, IronshroudPaths.IsServiceProcessFor(platform, userInteractive, variable, euid));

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
        const string machine = "/Library/Application Support/Ironshroud";

        Assert.Equal(machine, IronshroudPaths.ServicePrivateDataDirectoryFor(IronshroudPlatform.MacOS, true, local, machine));
        Assert.Equal(Path.Combine(local, "Ironshroud"), IronshroudPaths.ServicePrivateDataDirectoryFor(IronshroudPlatform.MacOS, false, local, machine));
        Assert.Equal(machine, IronshroudPaths.ServicePrivateDataDirectoryFor(IronshroudPlatform.Linux, true, local, machine));

        // Windows keeps the service account's own LocalAppData even as a service.
        Assert.Equal(Path.Combine(local, "Ironshroud"), IronshroudPaths.ServicePrivateDataDirectoryFor(IronshroudPlatform.Windows, true, local, machine));
    }

    [Fact]
    public void MacServicePathsFollowTheContract()
    {
        var paths = new MacServicePaths("/Library/Application Support/Ironshroud", "/var/run/ironshroud", "/var/run/ironshroud/ironshroud.sock");
        Assert.Equal("/Library/Application Support/Ironshroud/filter/rules.json", paths.RulesFile);
        Assert.Equal("/Library/Application Support/Ironshroud/filter/managed-rules.json", paths.ManagedRulesFile);
        Assert.Equal("/var/run/ironshroud/filter.sock", paths.FilterSocketPath);
    }
}
