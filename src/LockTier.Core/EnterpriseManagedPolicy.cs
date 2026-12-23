// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;

namespace LockTier.Core;

/// <summary>
/// Community Edition stub for MDM / GPO managed policy.
/// Official LockTier release builds include the commercial policy loader.
/// </summary>
public sealed record EnterpriseManagedPolicy
{
    public bool IsEnforced { get; init; }
    public bool LockProtectionOn { get; init; }
    public bool LockPrivacyShieldOn { get; init; }
    public bool ForceStrictOffline { get; init; }
    public bool EnforceCircuitBreaker { get; init; }
    public int CircuitBreakerMaxDenials { get; init; } = 5;
    public bool ForceOutboundPiiDlp { get; init; }
    public bool ForceInboundPiiDlp { get; init; }
    public bool RequireGatewayAuth { get; init; }
    public bool EnforceApprovedMcpOnly { get; init; }
    public IReadOnlyList<string> ApprovedMcpServers { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> ActiveDlpPacks { get; init; } = Array.Empty<string>();
    public string? AllowedRelayHost { get; init; }
    public string? FleetEndpoint { get; init; }
    public string? FleetToken { get; init; }
    public string StatusMessage { get; init; } = "No Enterprise managed policy active.";

    public static EnterpriseManagedPolicy Inactive(string reason = "No Enterprise managed policy active.") =>
        new() { IsEnforced = false, StatusMessage = reason };

    public static string DefaultPolicyPath() =>
        OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "LockTier", "managed-policy.json")
            : "/etc/locktier/managed-policy.json";

    public static EnterpriseManagedPolicy Load(LockTierLicenseInfo license, string? policyPath = null)
    {
        ArgumentNullException.ThrowIfNull(license);
        return Inactive("Managed policy requires an official LockTier Enterprise release build.");
    }
}
