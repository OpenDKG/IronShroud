// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;

namespace Ironshroud.Core;

/// <summary>
/// Community Edition stub for MDM / GPO managed policy.
/// Official IronShroud release builds include the commercial policy loader.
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
    public string? AllowedRelayHost { get; init; }
    public string? FleetEndpoint { get; init; }
    public string? FleetToken { get; init; }
    public string StatusMessage { get; init; } = "No Enterprise managed policy active.";

    public static EnterpriseManagedPolicy Inactive(string reason = "No Enterprise managed policy active.") =>
        new() { IsEnforced = false, StatusMessage = reason };

    public static string DefaultPolicyPath() =>
        OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Ironshroud", "managed-policy.json")
            : "/etc/ironshroud/managed-policy.json";

    public static EnterpriseManagedPolicy Load(IronshroudLicenseInfo license, string? policyPath = null)
    {
        ArgumentNullException.ThrowIfNull(license);
        return Inactive("Managed policy requires an official IronShroud Enterprise release build.");
    }
}
