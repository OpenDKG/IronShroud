// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.CompilerServices;
using LockTier.Contracts;

namespace LockTier.Core;

/// <summary>
/// Bridges Enterprise MDM <see cref="EnterpriseManagedPolicy.ForceStrictOffline"/> into
/// <see cref="StrictOfflineGate"/> at module load time so every outbound HTTP/feed/relay/VT
/// client across Community, Enterprise, Desktop, Service, and CLI fails closed automatically.
/// </summary>
internal static class StrictOfflineManagedPolicyBridge
{
    /// <summary>
    /// Test-only seam for simulating machine-wide MDM policy without writing to ProgramData.
    /// Production always loads the real managed policy from the machine path.
    /// </summary>
    internal static Func<EnterpriseManagedPolicy>? ManagedPolicyLoaderForTests { get; set; }

#pragma warning disable CA2255 // Intentional cross-layer bridge wired on LockTier.Core load.
    [ModuleInitializer]
#pragma warning restore CA2255
    internal static void Initialize()
    {
        StrictOfflineGate.RegisterManagedPolicyOfflineCheck(IsManagedStrictOfflineActive);
    }

    internal static EnterpriseManagedPolicy LoadEffectivePolicy() =>
        ManagedPolicyLoaderForTests?.Invoke() ??
        EnterpriseManagedPolicy.Load(LockTierLicenseVerifier.LoadFromMachineOrEnvironment());

    private static bool IsManagedStrictOfflineActive()
    {
        var policy = LoadEffectivePolicy();
        return policy.IsEnforced && policy.ForceStrictOffline;
    }
}
