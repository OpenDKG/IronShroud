// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;

namespace Ironshroud.Core;

public sealed record IronshroudLicenseInfo(
    bool IsValid,
    string Organization,
    string Tier,
    int Seats,
    DateTimeOffset ExpiresUtc,
    IReadOnlyCollection<string> Features,
    string StatusMessage,
    string LicenseId = "",
    IReadOnlyCollection<string>? Modules = null)
{
    public IReadOnlyCollection<string> EffectiveModules => Modules ?? Array.Empty<string>();

    public bool HasFeature(string feature) =>
        IsValid && Features.Contains(feature, StringComparer.OrdinalIgnoreCase);

    public bool HasModule(string module) =>
        IsValid && EffectiveModules.Contains(module, StringComparer.OrdinalIgnoreCase);

    public static IronshroudLicenseInfo Community(string reason = "Community (GPL-3.0) — no Enterprise license key supplied.") =>
        new(false, "Community", "community", 1, DateTimeOffset.MinValue, Array.Empty<string>(), reason, string.Empty, Array.Empty<string>());
}

/// <summary>
/// Community Edition stub. Official IronShroud release builds include the commercial
/// offline ECDSA P-256 verifier from the private IronShroud-Enterprise module.
/// </summary>
public static class IronshroudLicenseVerifier
{
    public const int MaxLicenseKeyLength = 8192;

    public static readonly IReadOnlySet<string> RevokedLicenseIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    public static IronshroudLicenseInfo LoadFromMachineOrEnvironment(
        string? explicitKey = null,
        DateTimeOffset? utcNow = null) =>
        Verify(explicitKey, utcNow);

    public static string DefaultMachineLicensePath() =>
        OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Ironshroud", "license.key")
            : "/etc/ironshroud/license.key";

    public static IronshroudLicenseInfo Verify(
        string? rawKey,
        DateTimeOffset? utcNow = null) =>
        string.IsNullOrWhiteSpace(rawKey)
            ? IronshroudLicenseInfo.Community()
            : IronshroudLicenseInfo.Community("Enterprise license verification requires an official IronShroud release build.");
}
