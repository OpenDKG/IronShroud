// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Text;
using LockTier.Infrastructure.Windows;
using LockTier.Infrastructure.Windows.Dns;
using Xunit;

namespace LockTier.Service.Tests;

public sealed class PrivacyDnsFailSafeLaunchTests
{
    [Fact]
    public void Fail_safe_powershell_is_started_from_system32_by_absolute_path()
    {
        var start = PrivacyDnsFailSafe.CreateHiddenPowerShellStart("Write-Output 1");

        Assert.True(Path.IsPathFullyQualified(start.FileName));
        Assert.Equal(WindowsSystemExecutables.PowerShell, start.FileName, ignoreCase: true);
        Assert.StartsWith(Environment.SystemDirectory, start.FileName, StringComparison.OrdinalIgnoreCase);
        Assert.False(start.UseShellExecute);
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes("Write-Output 1"));
        Assert.EndsWith($"-EncodedCommand {encoded}", start.Arguments, StringComparison.Ordinal);
    }

    [Fact]
    public void NeedsDnsPointing_detects_ipv6_router_leak_even_when_ipv4_already_points_at_loopback()
    {
        var (needsV4, needsV6) = PrivacyDnsFailSafe.NeedsDnsPointing(
        [
            IPAddress.Loopback,
            IPAddress.Parse("192.168.2.1"),
            IPAddress.Parse("fd30:5e60:5ecf::1"),
        ]);

        Assert.False(needsV4);
        Assert.True(needsV6);

        var (bothDoneV4, bothDoneV6) = PrivacyDnsFailSafe.NeedsDnsPointing(
        [
            IPAddress.Loopback,
            IPAddress.Parse("192.168.2.1"),
            IPAddress.IPv6Loopback,
            IPAddress.Parse("fd30:5e60:5ecf::1"),
        ]);

        Assert.False(bothDoneV4);
        Assert.False(bothDoneV6);
    }

    [Fact]
    public void BuildFallbackCandidates_preserves_live_ipv6_router_when_saved_backup_is_ipv4_only()
    {
        var candidates = PrivacyDnsFailSafe.BuildFallbackCandidates(
            savedAddresses: ["192.168.2.1"],
            currentAddresses: ["127.0.0.1", "192.168.2.1", "fd30:5e60:5ecf::1"],
            gatewayAndDhcpAddresses: ["192.168.2.1"]);

        Assert.Contains("192.168.2.1", candidates);
        Assert.Contains("fd30:5e60:5ecf::1", candidates);

        var ipv6Plan = DnsAdapterPlan.Build(IPAddress.IPv6Loopback.ToString(), candidates);
        Assert.True(DnsAdapterPlan.HasFallback(ipv6Plan));
        Assert.Equal(["::1", "fd30:5e60:5ecf::1"], ipv6Plan);
    }
}
