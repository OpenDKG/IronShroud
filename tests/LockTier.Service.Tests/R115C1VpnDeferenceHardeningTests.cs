// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Service;
using Xunit;

namespace LockTier.Service.Tests;

public sealed class R115C1VpnDeferenceHardeningTests
{
    [Theory]
    [InlineData("WireGuard", "Intel(R) Ethernet Controller I225-V")]
    [InlineData("Tailscale", "Realtek PCIe GbE Family Controller")]
    [InlineData("Proton VPN", "Intel(R) Wi-Fi 6E AX211 160MHz")]
    [InlineData("OpenVPN Wintun", "Broadcom NetXtreme Gigabit Ethernet")]
    [InlineData("Cisco AnyConnect", "MediaTek Wi-Fi 6 MT7921 Wireless LAN Card")]
    [InlineData("Zscaler Tunnel", "Qualcomm Atheros QCA61x4A Wireless Network Adapter")]
    public void Vpn_detection_ignores_renamed_physical_adapter_with_vpn_keyword_in_alias(string name, string description)
    {
        Assert.False(PrivacyDnsFailSafe.IsVpnAdapterName(name, description));
    }

    [Theory]
    [InlineData("Docker", "Intel(R) Ethernet Controller I225-V")]
    [InlineData("WSL", "Realtek PCIe GbE Family Controller")]
    [InlineData("Cloudflare", "Intel(R) Wi-Fi 6E AX211 160MHz")]
    [InlineData("CheckPoint", "Broadcom NetXtreme Gigabit Ethernet")]
    public void Virtual_interface_detection_ignores_renamed_physical_adapter_with_virtual_keyword_in_alias(string name, string description)
    {
        Assert.False(PrivacyDnsFailSafe.IsVirtualInterface(name, description));
    }

    [Theory]
    [InlineData("Ethernet 5", "Check Point Virtual Network Adapter For Windows x64")]
    [InlineData("Ethernet 6", "CHECK POINT Virtual Network Adapter")]
    public void Vpn_detection_recognizes_check_point_description_with_default_adapter_alias(string name, string description)
    {
        Assert.True(PrivacyDnsFailSafe.IsVpnAdapterName(name, description));
    }

    [Theory]
    [InlineData("Ethernet 3", "PANGP Virtual Ethernet Adapter")]
    [InlineData("Ethernet 4", "Fortinet Virtual Ethernet Adapter")]
    [InlineData("Ethernet 5", "SonicWall Virtual Adapter")]
    [InlineData("Ethernet 6", "Cisco AnyConnect Secure Mobility Client")]
    [InlineData("Ethernet 7", "Zscaler Client Connector")]
    [InlineData("Ethernet 8", "Ivanti Secure Access Client")]
    [InlineData("Ethernet 9", "Wintun Userspace Tunnel")]
    [InlineData("Ethernet 10", "Proton VPN TUN")]
    [InlineData("wg0", "WireGuard Tunnel")]
    [InlineData("Ethernet 11", "TAP-Windows Adapter V9")]
    [InlineData("Ethernet 12", "NordLayer VPN Adapter")]
    [InlineData("Ethernet 13", "Cloudflare WARP Tunnel")]
    [InlineData("Ethernet 14", "GlobalProtect Virtual Adapter")]
    [InlineData("Ethernet 15", "Cisco Secure Client Virtual Miniport Adapter")]
    [InlineData("Ethernet 16", "WAN Miniport (IKEv2)")]
    [InlineData("Ethernet 17", "WAN Miniport (L2TP)")]
    [InlineData("Ethernet 18", "WAN Miniport (PPTP)")]
    [InlineData("Ethernet 19", "WAN Miniport (SSTP)")]
    public void Vpn_detection_recognizes_driver_description_even_when_alias_is_generic(string name, string description)
    {
        Assert.True(PrivacyDnsFailSafe.IsVpnAdapterName(name, description));
    }

    [Theory]
    [InlineData("Ethernet 20", "WAN Miniport (IP)")]
    [InlineData("Ethernet 21", "WAN Miniport (PPPOE)")]
    public void Vpn_detection_does_not_overmatch_non_vpn_wan_miniport_descriptions(string name, string description)
    {
        Assert.False(PrivacyDnsFailSafe.IsVpnAdapterName(name, description));
    }

    [Fact]
    public void Vpn_detection_keeps_name_fallback_for_platforms_without_a_description()
    {
        Assert.True(PrivacyDnsFailSafe.IsVpnAdapterName("Tailscale", null));
        Assert.True(PrivacyDnsFailSafe.IsVpnAdapterName("WireGuard", "   "));
        Assert.False(PrivacyDnsFailSafe.IsVpnAdapterName("Ethernet", null));
    }

    [Theory]
    [InlineData("Ethernet", "Intel(R) Ethernet Connection (7) I219-V")]
    [InlineData("Ethernet 2", "Realtek PCIe GbE Family Controller")]
    [InlineData("Wi-Fi", "Intel(R) Wi-Fi 6E AX211 160MHz")]
    [InlineData("Wi-Fi 2", "Qualcomm Atheros QCA9377 Wireless Network Adapter")]
    [InlineData("Ethernet 3", "Broadcom NetXtreme Gigabit Ethernet")]
    [InlineData("Ethernet 4", "MediaTek Wi-Fi 6 MT7921 Wireless LAN Card")]
    [InlineData("Ethernet 5", "Marvell AQtion 5Gbit Network Adapter")]
    [InlineData("Ethernet 6", "ASIX AX88179 USB 3.0 to Gigabit Ethernet Adapter")]
    [InlineData("Bluetooth Network Connection", "Bluetooth Device (Personal Area Network)")]
    [InlineData("Ethernet 7", "Killer E3100G 2.5 Gigabit Ethernet Controller")]
    public void Standard_physical_nics_never_trigger_vpn_deference_or_virtual_detection(string name, string description)
    {
        Assert.False(PrivacyDnsFailSafe.IsVpnAdapterName(name, description));
        Assert.False(PrivacyDnsFailSafe.IsVirtualInterface(name, description));
    }

    [Theory]
    [InlineData(null, null)]
    [InlineData("", "")]
    [InlineData("   ", null)]
    [InlineData("Ethernet", null)]
    [InlineData(null, "Intel(R) Ethernet Controller I225-V")]
    public void Vpn_detection_handles_missing_values_without_matching_or_throwing(string? name, string? description)
    {
        Assert.False(PrivacyDnsFailSafe.IsVpnAdapterName(name, description));
    }

    [Fact]
    public void Vpn_and_virtual_detection_do_not_throw_on_unicode_homoglyph_or_long_names()
    {
        var zeroWidth = new string('\u200B', 64);
        var longAlias = new string('A', 4096);
        Assert.False(PrivacyDnsFailSafe.IsVpnAdapterName("Ethernet" + zeroWidth, "Intel(R) Ethernet Controller I225-V"));
        Assert.False(PrivacyDnsFailSafe.IsVpnAdapterName(longAlias, "Realtek PCIe GbE Family Controller"));
        Assert.False(PrivacyDnsFailSafe.IsVpnAdapterName("Ｅｔｈｅｒｎｅｔ", "ＷｉｒｅＧｕａｒｄ"));
        Assert.False(PrivacyDnsFailSafe.IsVirtualInterface("Ethernet" + zeroWidth, "Intel(R) Ethernet Controller I225-V"));
    }
}
