// SPDX-License-Identifier: GPL-3.0-or-later
using Ironshroud.Contracts;
using Ironshroud.Contracts.Ipc;
using Ironshroud.Infrastructure.Unix;

namespace Ironshroud.Infrastructure.MacOS;

/// <summary>
/// File-system layout of the macOS daemon (docs/MACOS_ARCHITECTURE.md). The shared Unix part
/// (data, run and filter paths) is <see cref="UnixServicePaths"/>; this record adds the launchd
/// label, plist and log locations.
/// </summary>
public sealed record MacServicePaths(string MachineDataDirectory, string RunDirectory, string IpcSocketPath)
    : UnixServicePaths(MachineDataDirectory, RunDirectory, IpcSocketPath)
{
    public const string DefaultRunDirectory = "/var/run/ironshroud";

    public const string LaunchdLabel = "com.ironshroud.service";

    public const string LaunchDaemonPlistPath = "/Library/LaunchDaemons/com.ironshroud.service.plist";

    public const string LogDirectory = "/Library/Logs/Ironshroud";

    public const string LogFilePath = "/Library/Logs/Ironshroud/ironshroudd.log";

    /// <summary>Production layout, honouring <c>IRONSHROUD_IPC_SOCKET</c> / <c>IRONSHROUD_FILTER_SOCKET</c>.</summary>
    public static MacServicePaths Default { get; } = new(
        IronshroudPaths.MachineDataDirectory,
        DefaultRunDirectory,
        IpcPipe.Endpoint)
    {
        FilterSocketOverride = Environment.GetEnvironmentVariable(FilterSocketVariable),
    };

    /// <summary>Last IronshroudFilter instance (pid@start) the daemon saw; 0600, daemon-private.</summary>
    public string FilterInstanceMarkerFile => Path.Combine(MachineDataDirectory, "filter-instance");

    /// <summary>A test layout rooted in <paramref name="root"/>.</summary>
    public static new MacServicePaths ForRoot(string root) => new(
        Path.Combine(root, "data"),
        Path.Combine(root, "run"),
        Path.Combine(root, "run", "ironshroud.sock"));
}
