// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts;

namespace LockTier.Service;

public static partial class ServiceInfo
{
    public const string ServiceName = "LockTier";

    public const string DisplayName = "LockTier";

    /// <summary>Set explicitly at process start so uptime is not affected by lazy type loading.</summary>
    public static DateTimeOffset StartedUtc { get; private set; } = DateTimeOffset.UtcNow;

    public static void MarkStarted() => StartedUtc = DateTimeOffset.UtcNow;

    public static string Milestone => ProductMilestone.Current;
}
