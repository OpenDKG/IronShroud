// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Service;
using Xunit;

namespace LockTier.Service.Tests;

public sealed class CorporateVpnDeferenceTests
{
    [Theory]
    [InlineData("CloudflareWARP", "Cloudflare WARP Tunnel")]
    [InlineData("NordLayer", "NordLayer VPN Adapter")]
    [InlineData("Cisco AnyConnect", "Cisco AnyConnect Secure Mobility Client")]
    [InlineData("Ethernet 3", "PANGP Virtual Ethernet Adapter")]
    [InlineData("FortiSSL", "Fortinet Virtual Ethernet Adapter")]
    [InlineData("Zscaler Tunnel", "Zscaler Client Connector")]
    [InlineData("Tailscale", "WireGuard Tunnel")]
    [InlineData("SonicWall NetExtender", "SonicWall Virtual Adapter")]
    [InlineData("CheckPoint VPN", "Check Point Virtual Network Adapter")]
    [InlineData("Ivanti Secure Access", "PulseSecure Virtual Adapter")]
    public void IsVpnAdapterName_RecognizesCorporateAndSmeVpns(string name, string description)
    {
        Assert.True(PrivacyDnsFailSafe.IsVpnAdapterName(name, description));
    }

    [Fact]
    public void IsVpnAdapterName_ReturnsFalseForStandardPhysicalNic()
    {
        Assert.False(PrivacyDnsFailSafe.IsVpnAdapterName("Ethernet", "Intel(R) Ethernet Controller I225-V"));
    }
}
