// SPDX-License-Identifier: GPL-3.0-or-later
using Ironshroud.Contracts;

namespace Ironshroud.Service;

public static partial class ServiceInfo
{
    public const string ServiceName = "Ironshroud";

    public const string DisplayName = "Ironshroud";

    /// <summary>Set explicitly at process start so uptime is not affected by lazy type loading.</summary>
    public static DateTimeOffset StartedUtc { get; private set; } = DateTimeOffset.UtcNow;

    public static void MarkStarted() => StartedUtc = DateTimeOffset.UtcNow;

    public static string Milestone => ProductMilestone.Current;
}
