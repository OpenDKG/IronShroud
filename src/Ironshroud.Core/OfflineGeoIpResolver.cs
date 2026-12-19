// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net;
using System.Net.Sockets;

namespace Ironshroud.Core;

public readonly record struct GeoOrigin(string Code, string Flag, string Name)
{
    public string ShortLabel =>
        string.Equals(Code, "—", StringComparison.Ordinal) ? "—"
        : string.Equals(Code, "LAN", StringComparison.Ordinal) ? "LAN · Local"
        : $"{Code} · {CompactName(Name)}";

    public string FullLabel =>
        string.Equals(Code, "—", StringComparison.Ordinal) ? "Unknown"
        : $"{Name} ({Code})";

    private static string CompactName(string fullName)
    {
        var paren = fullName.IndexOf('(', StringComparison.Ordinal);
        var baseName = (paren > 0 ? fullName[..paren] : fullName).Trim();
        return baseName switch
        {
            "United States" => "USA",
            "United Kingdom" => "UK",
            "North America" => "USA/NA",
            "Europe" => "Europe",
            "Asia-Pacific" => "Asia-Pac",
            "Latin America" => "LatAm",
            "Bosnia & Herzegovina" => "BiH",
            "United Arab Emirates" => "UAE",
            _ => baseName,
        };
    }
}

/// <summary>
/// 100% offline, zero-telemetry IP/Hostname Geo-Origin resolver.
/// Resolves LAN/loopback, major global cloud/CDN/AI infrastructure CIDRs, country-code TLDs,
/// and IANA Regional Internet Registry (RIR) IPv4 allocations in &lt;1 microsecond with zero
/// outbound network lookups and zero external database dependencies.
/// </summary>
public static class OfflineGeoIpResolver
{
    private static readonly GeoOrigin LocalLan = new("LAN", "🏠", "Local Network");
    private static readonly GeoOrigin Unknown = new("—", "", "Unknown");

    private static readonly (uint Network, uint Mask, GeoOrigin Origin)[] ExactCidrs =
    [
        // Well-known DNS / CDN / Cloud / Gaming / AI providers
        Cidr(1, 1, 1, 0, 24, "AU", "🇦🇺", "Australia (Cloudflare)"),
        Cidr(1, 0, 0, 0, 24, "AU", "🇦🇺", "Australia (Cloudflare)"),
        Cidr(8, 8, 8, 0, 24, "US", "🇺🇸", "United States (Google)"),
        Cidr(8, 8, 4, 0, 24, "US", "🇺🇸", "United States (Google)"),
        Cidr(9, 9, 9, 0, 24, "CH", "🇨🇭", "Switzerland (Quad9)"),
        Cidr(13, 64, 0, 0, 11, "US", "🇺🇸", "United States (Azure)"),
        Cidr(13, 104, 0, 0, 14, "US", "🇺🇸", "United States (Microsoft)"),
        Cidr(18, 184, 0, 0, 15, "DE", "🇩🇪", "Germany (AWS Frankfurt)"),
        Cidr(18, 192, 0, 0, 14, "DE", "🇩🇪", "Germany (AWS Frankfurt)"),
        Cidr(20, 0, 0, 0, 8, "US", "🇺🇸", "United States (Azure)"),
        Cidr(23, 0, 0, 0, 8, "US", "🇺🇸", "United States (Akamai CDN)"),
        Cidr(34, 0, 0, 0, 8, "US", "🇺🇸", "United States (Google Cloud)"),
        Cidr(35, 184, 0, 0, 13, "US", "🇺🇸", "United States (Google Cloud)"),
        Cidr(35, 198, 64, 0, 18, "DE", "🇩🇪", "Germany (Google Cloud)"),
        Cidr(40, 64, 0, 0, 10, "US", "🇺🇸", "United States (Microsoft)"),
        Cidr(49, 12, 0, 0, 15, "DE", "🇩🇪", "Germany (Hetzner)"),
        Cidr(51, 15, 0, 0, 16, "FR", "🇫🇷", "France (Scaleway)"),
        Cidr(51, 38, 0, 0, 16, "FR", "🇫🇷", "France (OVH)"),
        Cidr(52, 0, 0, 0, 10, "US", "🇺🇸", "United States (AWS)"),
        Cidr(54, 144, 0, 0, 12, "US", "🇺🇸", "United States (AWS)"),
        Cidr(65, 21, 0, 0, 16, "FI", "🇫🇮", "Finland (Hetzner)"),
        Cidr(65, 108, 0, 0, 15, "FI", "🇫🇮", "Finland (Hetzner)"),
        Cidr(78, 46, 0, 0, 15, "DE", "🇩🇪", "Germany (Hetzner)"),
        Cidr(88, 99, 0, 0, 16, "DE", "🇩🇪", "Germany (Hetzner)"),
        Cidr(91, 198, 174, 0, 24, "NL", "🇳🇱", "Netherlands (Wikimedia)"),
        Cidr(95, 216, 0, 0, 15, "FI", "🇫🇮", "Finland (Hetzner)"),
        Cidr(104, 16, 0, 0, 12, "US", "🇺🇸", "United States (Cloudflare)"),
        Cidr(104, 64, 0, 0, 10, "US", "🇺🇸", "United States (Akamai CDN)"),
        Cidr(116, 202, 0, 0, 15, "DE", "🇩🇪", "Germany (Hetzner)"),
        Cidr(138, 201, 0, 0, 16, "DE", "🇩🇪", "Germany (Hetzner)"),
        Cidr(140, 82, 112, 0, 20, "US", "🇺🇸", "United States (GitHub)"),
        Cidr(142, 250, 0, 0, 15, "US", "🇺🇸", "United States (Google)"),
        Cidr(148, 251, 0, 0, 16, "DE", "🇩🇪", "Germany (Hetzner)"),
        Cidr(151, 101, 0, 0, 16, "US", "🇺🇸", "United States (Fastly)"),
        Cidr(155, 133, 224, 0, 19, "US", "🇺🇸", "United States (Valve / Steam)"),
        Cidr(160, 79, 104, 0, 23, "US", "🇺🇸", "United States (Anthropic)"),
        Cidr(162, 159, 0, 0, 16, "US", "🇺🇸", "United States (Cloudflare)"),
        Cidr(162, 254, 192, 0, 21, "US", "🇺🇸", "United States (Valve / Steam)"),
        Cidr(172, 64, 0, 0, 13, "US", "🇺🇸", "United States (Cloudflare)"),
        Cidr(172, 217, 0, 0, 16, "US", "🇺🇸", "United States (Google)"),
        Cidr(178, 63, 0, 0, 16, "DE", "🇩🇪", "Germany (Hetzner)"),
        Cidr(185, 25, 180, 0, 22, "NL", "🇳🇱", "Netherlands (Valve / Steam EU)"),
        Cidr(185, 199, 108, 0, 22, "US", "🇺🇸", "United States (GitHub)"),
        Cidr(188, 114, 96, 0, 22, "US", "🇺🇸", "United States (Cloudflare)"),
        Cidr(192, 30, 252, 0, 22, "US", "🇺🇸", "United States (GitHub)"),
        Cidr(195, 201, 0, 0, 16, "DE", "🇩🇪", "Germany (Hetzner)"),
        Cidr(199, 232, 0, 0, 16, "US", "🇺🇸", "United States (Fastly CDN)"),
        Cidr(216, 58, 192, 0, 19, "US", "🇺🇸", "United States (Google)"),
        Cidr(216, 239, 32, 0, 19, "US", "🇺🇸", "United States (Google)"),
    ];

    private static readonly Dictionary<string, GeoOrigin> CountryTlds = new(StringComparer.OrdinalIgnoreCase)
    {
        ["rs"] = new("RS", "🇷🇸", "Serbia"),
        ["de"] = new("DE", "🇩🇪", "Germany"),
        ["nl"] = new("NL", "🇳🇱", "Netherlands"),
        ["uk"] = new("GB", "🇬🇧", "United Kingdom"),
        ["fr"] = new("FR", "🇫🇷", "France"),
        ["it"] = new("IT", "🇮🇹", "Italy"),
        ["ch"] = new("CH", "🇨🇭", "Switzerland"),
        ["at"] = new("AT", "🇦🇹", "Austria"),
        ["es"] = new("ES", "🇪🇸", "Spain"),
        ["pl"] = new("PL", "🇵🇱", "Poland"),
        ["se"] = new("SE", "🇸🇪", "Sweden"),
        ["fi"] = new("FI", "🇫🇮", "Finland"),
        ["ie"] = new("IE", "🇮🇪", "Ireland"),
        ["no"] = new("NO", "🇳🇴", "Norway"),
        ["cz"] = new("CZ", "🇨🇿", "Czechia"),
        ["hr"] = new("HR", "🇭🇷", "Croatia"),
        ["ba"] = new("BA", "🇧🇦", "Bosnia & Herzegovina"),
        ["me"] = new("ME", "🇲🇪", "Montenegro"),
        ["si"] = new("SI", "🇸🇮", "Slovenia"),
        ["us"] = new("US", "🇺🇸", "United States"),
        ["ca"] = new("CA", "🇨🇦", "Canada"),
        ["jp"] = new("JP", "🇯🇵", "Japan"),
        ["kr"] = new("KR", "🇰🇷", "South Korea"),
        ["sg"] = new("SG", "🇸🇬", "Singapore"),
        ["au"] = new("AU", "🇦🇺", "Australia"),
        ["in"] = new("IN", "🇮🇳", "India"),
        ["br"] = new("BR", "🇧🇷", "Brazil"),
        ["cn"] = new("CN", "🇨🇳", "China"),
        ["ru"] = new("RU", "🇷🇺", "Russia"),
        ["ae"] = new("AE", "🇦🇪", "United Arab Emirates"),
        ["tr"] = new("TR", "🇹🇷", "Turkey"),
        ["za"] = new("ZA", "🇿🇦", "South Africa"),
        ["eu"] = new("EU", "🇪🇺", "European Union"),
    };

    public static GeoOrigin Resolve(string? remoteEndpoint, string? hostName = null)
    {
        if (!string.IsNullOrWhiteSpace(hostName))
        {
            var trimmedHost = hostName.Trim().TrimEnd('.');
            var lastDot = trimmedHost.LastIndexOf('.');
            if (lastDot > 0 && lastDot < trimmedHost.Length - 1)
            {
                var tld = trimmedHost[(lastDot + 1)..];
                if (CountryTlds.TryGetValue(tld, out var tldOrigin))
                {
                    return tldOrigin;
                }
            }
        }

        var ip = ExtractIp(remoteEndpoint);
        if (ip is null)
        {
            return Unknown;
        }

        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
        {
            return LocalLan;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || (ip.GetAddressBytes()[0] & 0xFE) == 0xFC)
            {
                return LocalLan;
            }
            return ResolveIpv6Rir(ip);
        }

        var b = ip.GetAddressBytes();
        if (b[0] == 10 || b[0] == 127 || b[0] == 0
            || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
            || (b[0] == 192 && b[1] == 168)
            || (b[0] == 169 && b[1] == 254)
            || (b[0] == 100 && b[1] >= 64 && b[1] <= 127))
        {
            return LocalLan;
        }

        var ipVal = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        foreach (var (net, mask, origin) in ExactCidrs)
        {
            if ((ipVal & mask) == net)
            {
                return origin;
            }
        }

        // Accurate IANA /8 RIR regional fallback (zero external lookups)
        return ResolveIpv4Rir(b[0]);
    }

    private static GeoOrigin ResolveIpv4Rir(byte firstOctet) => firstOctet switch
    {
        // RIPE NCC (Europe, Middle East, Central Asia)
        2 or 5 or 31 or 37 or 46 or 51 or 62 or (>= 77 and <= 95) or 109 or 141 or 145
            or (>= 176 and <= 178) or 185 or 188 or (>= 193 and <= 195) or (>= 212 and <= 213) or 217
            => new("EU", "🇪🇺", "Europe (RIPE)"),

        // APNIC (Asia-Pacific)
        1 or 14 or 27 or 36 or 39 or 42 or 43 or 49 or (>= 58 and <= 61) or 101 or 103 or 106
            or (>= 110 and <= 126) or 150 or 153 or 163 or 171 or 175 or (>= 180 and <= 183)
            or 202 or 203 or (>= 210 and <= 211) or (>= 218 and <= 223)
            => new("APAC", "🌏", "Asia-Pacific (APNIC)"),

        // LACNIC (Latin America & Caribbean)
        177 or 179 or 181 or 186 or 187 or 189 or 190 or 191 or 200 or 201
            => new("LATAM", "🌎", "Latin America (LACNIC)"),

        // AFRINIC (Africa)
        41 or 102 or 105 or 154 or 196 or 197
            => new("AF", "🌍", "Africa (AFRINIC)"),

        // ARIN (North America / Global US clouds)
        _ => new("US", "🇺🇸", "North America (ARIN)"),
    };

    private static GeoOrigin ResolveIpv6Rir(IPAddress ip)
    {
        var bytes = ip.GetAddressBytes();
        var prefix = ((ushort)bytes[0] << 8) | bytes[1];
        return prefix switch
        {
            0x2A00 or 0x2A01 or 0x2A02 or 0x2A03 or 0x2A04 or 0x2A05 or 0x2A06 or 0x2A07 or 0x2A09 or 0x2A0A or 0x2A0B or 0x2A0C or 0x2A0D or 0x2A0E => new("EU", "🇪🇺", "Europe (RIPE)"),
            0x2400 or 0x2401 or 0x2402 or 0x2403 or 0x2404 or 0x2405 or 0x2406 or 0x2407 or 0x2408 or 0x2409 or 0x240A => new("APAC", "🌏", "Asia-Pacific (APNIC)"),
            0x2800 or 0x2801 or 0x2803 or 0x2804 or 0x2806 => new("LATAM", "🌎", "Latin America (LACNIC)"),
            0x2C0F => new("AF", "🌍", "Africa (AFRINIC)"),
            _ => new("US", "🇺🇸", "North America (ARIN)"),
        };
    }

    private static IPAddress? ExtractIp(string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint)) return null;
        var text = endpoint.Trim();
        if (text == "*" || text == "*:*" || text == "0.0.0.0:0" || text == "[::]:0") return null;

        if (text.StartsWith('['))
        {
            var close = text.IndexOf(']');
            if (close > 1) text = text[1..close];
        }
        else
        {
            var colon = text.LastIndexOf(':');
            if (colon > 0 && text.IndexOf(':') == colon)
            {
                text = text[..colon];
            }
        }

        var pct = text.IndexOf('%');
        if (pct > 0) text = text[..pct];

        return IPAddress.TryParse(text, out var parsed) ? parsed : null;
    }

    private static (uint Network, uint Mask, GeoOrigin Origin) Cidr(
        byte a, byte b, byte c, byte d, int prefixLen, string code, string flag, string name)
    {
        var ip = ((uint)a << 24) | ((uint)b << 16) | ((uint)c << 8) | d;
        var mask = prefixLen == 0 ? 0u : ~((1u << (32 - prefixLen)) - 1u);
        return (ip & mask, mask, new GeoOrigin(code, flag, name));
    }
}
