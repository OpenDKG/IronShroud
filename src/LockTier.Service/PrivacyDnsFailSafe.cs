// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using LockTier.Infrastructure.Windows.Dns;

namespace LockTier.Service;

/// <summary>
/// Failsafe for the adapter DNS change the Privacy Shield helper makes. If the resolver is not
/// running (disabled, stopped or failed) while an adapter still points at 127.0.0.1, every name
/// lookup on that adapter dies. The service therefore restores the saved DNS, or resets the adapter
/// to DHCP when no backup is available, so stopping LockTier or the service always returns the machine
/// to a working network. The service runs as LocalSystem and needs no elevation prompt.
/// </summary>
public static class PrivacyDnsFailSafe
{
    private static readonly string BackupPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "LockTier",
        "privacy-shield-dns-backup.json");

    public static string? LastError { get; private set; }

    /// <summary>True when any non-loopback adapter still sends DNS to the loopback resolver.</summary>
    public static bool AnyAdapterUsesLoopbackDns()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.OperationalStatus == OperationalStatus.Up &&
                                  adapter.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .Any(adapter => adapter.GetIPProperties().DnsAddresses.Any(System.Net.IPAddress.IsLoopback));
        }
        catch (NetworkInformationException)
        {
            return false;
        }
    }

    /// <summary>
    /// Ensures either the preferred adapter or the active default-route adapter points at the
    /// loopback resolver while retaining its previous non-loopback servers as fallback.
    /// Intended strictly for the elevated service host; unit tests must not invoke this on live NICs.
    /// </summary>
    private static readonly string[] VpnAdapterKeywords =
    [
        "protonvpn", "proton vpn", "wireguard", "wintun", "mullvad", "openvpn",
        "tap-windows", "nordlynx", "nordlayer", "cloudflarewarp", "cloudflare warp",
        "tailscale", "zerotier", "expressvpn", "surfshark", "anyconnect",
        "globalprotect", "pangp", "fortinet", "fortissl", "forticlient",
        "zscaler", "sonicwall", "checkpoint", "check point", "cisco secure client",
        "ivanti", "pulsesecure", "sophos", "ivpn", "windscribe",
        "wan miniport (ikev2)", "wan miniport (l2tp)", "wan miniport (pptp)",
        "wan miniport (sstp)",
    ];

    /// <summary>
    /// True when an adapter's driver-supplied description matches a known consumer, SME, or corporate
    /// VPN tunnel. The connection alias (adapter name) is user-renamable, so it is only used as a
    /// fallback on platforms that do not expose a description; matching it would let a renamed
    /// physical NIC disable DNS enforcement.
    /// </summary>
    public static bool IsVpnAdapterName(string? name, string? description)
    {
        if (!TryGetAdapterIdentity(name, description, out var identity))
        {
            return false;
        }

        return VpnAdapterKeywords.Any(k => identity.Contains(k, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Detects whether an active VPN tunnel interface is currently Up on this machine.
    /// Used to avoid overriding DNS routing when a user runs Proton VPN, Mullvad, WireGuard,
    /// OpenVPN, Tailscale, or similar VPN clients.
    /// </summary>
    public static bool TryDetectActiveVpnAdapter(out string vpnAdapterName)
    {
        vpnAdapterName = string.Empty;
        try
        {
            foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (adapter.OperationalStatus != OperationalStatus.Up ||
                    adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                var isVpnByName = IsVpnAdapterName(adapter.Name, adapter.Description);
                var isTunnelWithIp = adapter.NetworkInterfaceType == NetworkInterfaceType.Tunnel &&
                    adapter.GetIPProperties().UnicastAddresses.Any(u =>
                        !IPAddress.IsLoopback(u.Address) &&
                        !u.Address.IsIPv6LinkLocal);

                if (isVpnByName || isTunnelWithIp)
                {
                    vpnAdapterName = string.IsNullOrWhiteSpace(adapter.Name) ? adapter.Description : adapter.Name;
                    return true;
                }
            }
        }
        catch (NetworkInformationException)
        {
        }

        return false;
    }

    public static bool EnsureAdapterPointed(string? preferredAdapterAlias, string resolverAddress = "127.0.0.1")
    {
        // Privacy guarantee: when no explicit adapter override is configured and an active VPN
        // tunnel (e.g. Proton VPN, Mullvad, WireGuard, OpenVPN) is running, do not redirect the
        // host DNS to 127.0.0.1/Cloudflare so the VPN's own DNS routing is preserved.
        if (string.IsNullOrWhiteSpace(preferredAdapterAlias) &&
            TryDetectActiveVpnAdapter(out var activeVpn))
        {
            LastError = $"Active VPN detected ({activeVpn}) — automatic 127.0.0.1 DNS setup skipped to preserve your VPN's DNS routing.";
            return false;
        }

        var adapter = SelectTargetAdapter(preferredAdapterAlias);
        if (adapter is null)
        {
            LastError = "No active default-route network adapter was found for automatic 127.0.0.1 DNS setup.";
            return false;
        }

        var currentIps = adapter.GetIPProperties().DnsAddresses;
        var (needsV4, needsV6) = NeedsDnsPointing(currentIps);
        if (!needsV4 && !needsV6)
        {
            LastError = null;
            return false;
        }

        var currentStrings = currentIps.Select(address => address.ToString()).ToArray();
        var savedStrings = DnsAdapterSnapshot.TryReadServerAddresses(BackupPath, adapter.Name, out var saved)
            ? saved.ToArray()
            : [];
        var gatewayAndDhcp = adapter.GetIPProperties().GatewayAddresses
            .Select(gw => gw.Address)
            .Concat(adapter.GetIPProperties().DhcpServerAddresses)
            .Where(addr => !IPAddress.IsLoopback(addr) && !IPAddress.Any.Equals(addr) && !IPAddress.IPv6Any.Equals(addr))
            .Select(addr => addr.ToString())
            .ToArray();

        var previous = BuildFallbackCandidates(savedStrings, currentStrings, gatewayAndDhcp);
        var ipv4Plan = DnsAdapterPlan.Build(
            resolverAddress,
            previous.Where(text => IPAddress.TryParse(text, out var addr) && !addr.IsIPv6SiteLocal));
        var ipv6Plan = DnsAdapterPlan.Build(
            IPAddress.IPv6Loopback.ToString(),
            previous.Where(text => IPAddress.TryParse(text, out var addr) && !addr.IsIPv6SiteLocal));

        var applyV4 = needsV4 && DnsAdapterPlan.HasFallback(ipv4Plan);
        var applyV6 = needsV6 && DnsAdapterPlan.HasFallback(ipv6Plan);
        if (!applyV4 && !applyV6)
        {
            LastError = needsV4
                ? $"Adapter '{adapter.Name}' has no valid IPv4 fallback DNS/gateway yet."
                : $"Adapter '{adapter.Name}' has no valid IPv6 fallback DNS/gateway yet.";
            return false;
        }

        var aliasLiteral = EscapePowerShellSingleQuoted(adapter.Name);
        var backupLiteral = EscapePowerShellSingleQuoted(BackupPath);
        var setV4Block = applyV4
            ? $$"""
                try {
                  Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses @('{{string.Join("','", ipv4Plan.Select(EscapePowerShellSingleQuoted))}}')
                } catch {
                  netsh interface ipv4 set dnsservers name="$alias" static '{{EscapePowerShellSingleQuoted(ipv4Plan[0])}}' validate=no | Out-Null
                  {{string.Join("\n  ", ipv4Plan.Skip(1).Select((addr, i) => $"netsh interface ipv4 add dnsservers name=\"$alias\" '{EscapePowerShellSingleQuoted(addr)}' index={i + 2} validate=no | Out-Null"))}}
                }
                """
            : string.Empty;
        var setV6Block = applyV6
            ? $$"""
                try {
                  Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses @('{{string.Join("','", ipv6Plan.Select(EscapePowerShellSingleQuoted))}}')
                } catch {
                  try {
                    netsh interface ipv6 set dnsservers name="$alias" static '{{EscapePowerShellSingleQuoted(ipv6Plan[0])}}' validate=no | Out-Null
                    {{string.Join("\n    ", ipv6Plan.Skip(1).Select((addr, i) => $"netsh interface ipv6 add dnsservers name=\"$alias\" '{EscapePowerShellSingleQuoted(addr)}' index={i + 2} validate=no | Out-Null"))}}
                  } catch { }
                }
                """
            : string.Empty;

        var script = $$"""
            $ErrorActionPreference = 'Stop'
            $backup = '{{backupLiteral}}'
            $alias = '{{aliasLiteral}}'
            if (-not (Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue)) { exit 0 }
            $directory = Split-Path -Parent $backup
            New-Item -ItemType Directory -Force -Path $directory | Out-Null
            if (-not (Test-Path -LiteralPath $backup)) {
              $entries = @(Get-DnsClientServerAddress | Where-Object { $_.AddressFamily -in 2,23 } | ForEach-Object {
                [pscustomobject]@{
                  interfaceAlias = $_.InterfaceAlias
                  interfaceIndex = $_.InterfaceIndex
                  addressFamily = [int]$_.AddressFamily
                  serverAddresses = @($_.ServerAddresses)
                }
              })
              [pscustomobject]@{
                capturedUtc = [DateTimeOffset]::UtcNow.ToString('O')
                machine = $env:COMPUTERNAME
                interfaces = $entries
              } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $backup -Encoding UTF8
            }
            {{setV4Block}}
            {{setV6Block}}
            ipconfig /flushdns | Out-Null
            Write-Host "Privacy Shield DNS automatically pointed '$alias' at the loopback resolver."
            """;

        return RunHiddenPowerShell(script);
    }

    internal static (bool NeedsV4, bool NeedsV6) NeedsDnsPointing(IEnumerable<IPAddress> currentIps)
    {
        var list = currentIps as IList<IPAddress> ?? currentIps.ToArray();
        var firstV4 = list.FirstOrDefault(address => address.AddressFamily == AddressFamily.InterNetwork);
        var needsV4 = firstV4 is null || !IPAddress.IsLoopback(firstV4);

        var validV6 = list
            .Where(address => address.AddressFamily == AddressFamily.InterNetworkV6 &&
                              !address.IsIPv6SiteLocal &&
                              !address.IsIPv6Multicast &&
                              !IPAddress.IPv6Any.Equals(address))
            .ToArray();
        var hasNonLoopbackV6 = validV6.Any(address => !IPAddress.IsLoopback(address));
        var needsV6 = hasNonLoopbackV6 && !IPAddress.IsLoopback(validV6[0]);

        return (needsV4, needsV6);
    }

    /// <summary>
    /// Restores saved DNS for adapters that point at the loopback resolver right now. Only touched
    /// adapters change, and only when the resolver is not running. Returns true when something was
    /// changed or attempted.
    /// </summary>
    public static bool RestoreIfNeeded()
    {
        if (!AnyAdapterUsesLoopbackDns())
        {
            return false;
        }

        var backup = BackupPath.Replace("'", "''", StringComparison.Ordinal);
        var script = $$"""
            $ErrorActionPreference = 'Stop'
            $backup = '{{backup}}'
            $targets = @(
              @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Where-Object { @($_.ServerAddresses) -contains '127.0.0.1' }) +
              @(Get-DnsClientServerAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue |
                Where-Object { @($_.ServerAddresses) -contains '::1' })
            )
            if ($targets.Count -eq 0) { exit 0 }
            $usable = $false
            if (Test-Path -LiteralPath $backup) {
              $item = Get-Item -LiteralPath $backup -Force
              $ownerSid = $null
              try {
                $acl = Get-Acl -LiteralPath $backup
                $sidObj = $acl.GetOwner([System.Security.Principal.SecurityIdentifier])
                if ($sidObj) { $ownerSid = $sidObj.Value }
              } catch { }
              if (-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
                  $ownerSid -in @('S-1-5-18', 'S-1-5-32-544')) {
                $snapshot = Get-Content -LiteralPath $backup -Raw | ConvertFrom-Json
                $valid = $true
                foreach ($entry in @($snapshot.interfaces)) {
                  foreach ($address in @($entry.serverAddresses)) {
                    $parsed = $null
                    if (-not [System.Net.IPAddress]::TryParse([string]$address, [ref]$parsed)) { $valid = $false }
                  }
                }
                if ($valid) {
                  $usable = $true
                  $covered = @()
                  foreach ($entry in @($snapshot.interfaces)) {
                    $familyInt = [int]$entry.addressFamily
                    $matching = @($targets | Where-Object {
                      $_.InterfaceAlias -eq $entry.interfaceAlias -and [int]$_.AddressFamily -eq $familyInt
                    })
                    if ($matching.Count -gt 0) {
                      $covered += "$($entry.interfaceAlias)|$familyInt"
                      $familyName = if ($familyInt -eq 23) { 'IPv6' } else { 'IPv4' }
                      $familyTargets = @(Get-DnsClientServerAddress -InterfaceAlias $entry.interfaceAlias -AddressFamily $familyName -ErrorAction SilentlyContinue)
                      if ($familyTargets.Count -gt 0) {
                        if (@($entry.serverAddresses).Count -eq 0) {
                          Set-DnsClientServerAddress -InputObject $familyTargets -ResetServerAddresses
                        } else {
                          Set-DnsClientServerAddress -InputObject $familyTargets -ServerAddresses @($entry.serverAddresses)
                        }
                      }
                    }
                  }
                  foreach ($target in $targets) {
                    $key = "$($target.InterfaceAlias)|$([int]$target.AddressFamily)"
                    if ($covered -notcontains $key) {
                      Set-DnsClientServerAddress -InputObject $target -ResetServerAddresses
                    }
                  }
                }
              }
            }
            if (-not $usable) {
              # No trustworthy snapshot: fall back to DHCP instead of applying attacker input.
              foreach ($target in $targets) {
                Set-DnsClientServerAddress -InputObject $target -ResetServerAddresses
              }
            }
            ipconfig /flushdns | Out-Null
            Write-Host "Privacy Shield DNS failsafe processed $($targets.Count) adapter(s)."
            """;

        return RunHiddenPowerShell(script);
    }

    /// <summary>
    /// Selects candidate fallback DNS servers from saved backup entries, current adapter entries,
    /// and gateway/DHCP addresses, preserving both IPv4 and IPv6 fallbacks independently so a saved
    /// IPv4-only backup never drops live IPv6 router DNS servers needed to configure <c>::1</c>.
    /// </summary>
    public static IReadOnlyList<string> BuildFallbackCandidates(
        IEnumerable<string>? savedAddresses,
        IEnumerable<string>? currentAddresses,
        IEnumerable<string>? gatewayAndDhcpAddresses)
    {
        var savedValid = FilterNonLoopbackAddresses(savedAddresses);
        var currentValid = FilterNonLoopbackAddresses(currentAddresses);
        var fallbackValid = FilterNonLoopbackAddresses(gatewayAndDhcpAddresses);

        var ipv4 = HasValidFamily(savedValid, AddressFamily.InterNetwork)
            ? FilterFamily(savedValid, AddressFamily.InterNetwork)
            : HasValidFamily(currentValid, AddressFamily.InterNetwork)
                ? FilterFamily(currentValid, AddressFamily.InterNetwork)
                : FilterFamily(fallbackValid, AddressFamily.InterNetwork);

        var ipv6 = HasValidFamily(savedValid, AddressFamily.InterNetworkV6)
            ? FilterFamily(savedValid, AddressFamily.InterNetworkV6)
            : HasValidFamily(currentValid, AddressFamily.InterNetworkV6)
                ? FilterFamily(currentValid, AddressFamily.InterNetworkV6)
                : FilterFamily(fallbackValid, AddressFamily.InterNetworkV6);

        return ipv4
            .Concat(ipv6)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    /// <summary>
    /// True when the adapter's driver-supplied description looks like a virtual or tunnel interface.
    /// The user-renamable alias is only consulted when no description is available, so renaming a
    /// physical NIC cannot push it behind another adapter during target selection.
    /// </summary>
    public static bool IsVirtualInterface(string? name, string? description)
    {
        if (!TryGetAdapterIdentity(name, description, out var identity))
        {
            return false;
        }

        return identity.Contains("vEthernet", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("WSL", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("Docker", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("VMware", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("VirtualBox", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("TAP-Windows", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("WireGuard", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("Tailscale", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("ZeroTier", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("Cloudflare", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("NordLayer", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("Zscaler", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("PanGP", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("AnyConnect", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("Forti", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("SonicWall", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("CheckPoint", StringComparison.OrdinalIgnoreCase) ||
               identity.Contains("Check Point", StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryGetAdapterIdentity(string? name, string? description, out string identity)
    {
        identity = string.IsNullOrWhiteSpace(description) ? (name ?? string.Empty) : description;
        return !string.IsNullOrWhiteSpace(identity);
    }

    private static string[] FilterNonLoopbackAddresses(IEnumerable<string>? addresses) =>
        (addresses ?? [])
        .Where(text => IPAddress.TryParse(text, out var addr) &&
                       !IPAddress.IsLoopback(addr) &&
                       !IPAddress.Any.Equals(addr) &&
                       !IPAddress.IPv6Any.Equals(addr) &&
                       !addr.IsIPv6SiteLocal)
        .Distinct(StringComparer.OrdinalIgnoreCase)
        .ToArray();

    private static bool HasValidFamily(IEnumerable<string> addresses, AddressFamily family) =>
        addresses.Any(text => IPAddress.TryParse(text, out var addr) &&
                              addr.AddressFamily == family);

    private static IEnumerable<string> FilterFamily(IEnumerable<string> addresses, AddressFamily family) =>
        addresses.Where(text => IPAddress.TryParse(text, out var addr) &&
                                addr.AddressFamily == family);

    private static NetworkInterface? SelectTargetAdapter(string? preferredAdapterAlias)
    {
        try
        {
            var candidates = NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.OperationalStatus == OperationalStatus.Up &&
                                  adapter.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                                  adapter.NetworkInterfaceType != NetworkInterfaceType.Tunnel)
                .ToArray();

            if (!string.IsNullOrWhiteSpace(preferredAdapterAlias))
            {
                var preferred = candidates.FirstOrDefault(adapter =>
                    string.Equals(adapter.Name, preferredAdapterAlias.Trim(), StringComparison.OrdinalIgnoreCase));
                if (preferred is not null)
                {
                    return preferred;
                }
            }

            return candidates
                .Where(adapter => adapter.GetIPProperties().GatewayAddresses.Any(gw =>
                    gw.Address.AddressFamily == AddressFamily.InterNetwork &&
                    !IPAddress.Any.Equals(gw.Address)))
                .OrderBy(adapter => IsVirtualInterface(adapter.Name, adapter.Description) ? 1 : 0)
                .ThenBy(adapter => adapter.Name, StringComparer.OrdinalIgnoreCase)
                .FirstOrDefault();
        }
        catch (NetworkInformationException)
        {
            return null;
        }
    }

    private static string EscapePowerShellSingleQuoted(string value) =>
        value.Replace("'", "''", StringComparison.Ordinal);

    internal static ProcessStartInfo CreateHiddenPowerShellStart(string script)
    {
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        return new ProcessStartInfo(
            LockTier.Infrastructure.Windows.WindowsSystemExecutables.PowerShell,
            $"-NoProfile -ExecutionPolicy Bypass -EncodedCommand {encoded}")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
    }

    private static bool RunHiddenPowerShell(string script)
    {
        try
        {
            using var process = Process.Start(CreateHiddenPowerShellStart(script));

            if (process is null)
            {
                LastError = "Could not start PowerShell to configure adapter DNS.";
                return false;
            }

            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(45_000))
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch (Exception exception) when (exception is InvalidOperationException or System.ComponentModel.Win32Exception)
                {
                }

                LastError = "Timed out while configuring adapter DNS to 127.0.0.1.";
                return false;
            }

            _ = stdout.Wait(500);
            _ = stderr.Wait(500);
            if (process.ExitCode == 0)
            {
                LastError = null;
                return true;
            }

            var errorText = stderr.IsCompletedSuccessfully ? stderr.Result.Trim() : string.Empty;
            if (string.IsNullOrWhiteSpace(errorText) && stdout.IsCompletedSuccessfully)
            {
                errorText = stdout.Result.Trim();
            }

            LastError = string.IsNullOrWhiteSpace(errorText)
                ? $"Adapter DNS configuration exited with code {process.ExitCode}."
                : $"Adapter DNS configuration failed: {errorText}";
            return false;
        }
        catch (Exception exception) when (exception is
                     System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            LastError = $"Adapter DNS configuration failed: {exception.Message}";
            return false;
        }
    }
}
