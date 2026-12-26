// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;

namespace LockTier.Core;

public sealed record LockTierLicenseInfo(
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

    public bool HasSiemExportEntitlement =>
        IsValid &&
        (HasFeature("siem-export") ||
         HasModule("siem-export") ||
         string.Equals(Tier, "enterprise", StringComparison.OrdinalIgnoreCase));

    public static LockTierLicenseInfo Community(string reason = "Community (GPL-3.0) — no Enterprise license key supplied.") =>
        new(false, "Community", "community", 1, DateTimeOffset.MinValue, Array.Empty<string>(), reason, string.Empty, Array.Empty<string>());
}

/// <summary>
/// Community Edition stub. Official LockTier release builds include the commercial
/// offline ECDSA P-256 verifier from the private LockTier-Enterprise module.
/// </summary>
public static class LockTierLicenseVerifier
{
    public const int MaxLicenseKeyLength = 8192;

    public static readonly IReadOnlySet<string> RevokedLicenseIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

    public static void InvalidateCache() { }

    public static LockTierLicenseInfo LoadFromMachineOrEnvironment(
        string? explicitKey = null,
        DateTimeOffset? utcNow = null) =>
        Verify(explicitKey, utcNow);

    public static string DefaultMachineLicensePath() =>
        OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "LockTier", "license.key")
            : "/etc/locktier/license.key";

    public static LockTierLicenseInfo Verify(
        string? rawKey,
        DateTimeOffset? utcNow = null) =>
        string.IsNullOrWhiteSpace(rawKey)
            ? LockTierLicenseInfo.Community()
            : LockTierLicenseInfo.Community("Enterprise license verification requires an official LockTier release build.");
}
