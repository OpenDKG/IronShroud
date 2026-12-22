// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Monitoring;

namespace LockTier.Presentation;

/// <summary>Snapshot source backed by the Windows service pipe. The UI never reads the service DB.</summary>
public sealed class ServiceSnapshotSource(IServiceRequestClient client) : IConnectionSnapshotSource
{
    public string Name => $"Service ({PlatformText.IpcTransport})";

    public TimeSpan PollInterval => TimeSpan.FromSeconds(1);

    public Task<ConnectionSnapshot> CaptureAsync(CancellationToken cancellationToken) =>
        client.SendAsync<ConnectionSnapshot>(IpcCommandTypes.Snapshot, payload: null, cancellationToken);
}
