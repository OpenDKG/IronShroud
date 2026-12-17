// SPDX-License-Identifier: GPL-3.0-or-later
using Ironshroud.Contracts.Firewall;
using Ironshroud.Contracts.Ipc;
using Ironshroud.Presentation;

namespace Ironshroud.UI.Avalonia;

/// <summary>
/// Row actions shared by connection lists: block the executable through Ironshroud Shield and end a
/// process after an explicit confirmation. Failures come back as text instead of exceptions so any
/// page can show them in its status line.
/// </summary>
public sealed class ConnectionActionService(
    IServiceRequestClient? client,
    IUserInteraction ui,
    IProcessActions processes)
{
    private readonly FirewallDefaultsStore _defaults = FirewallDefaultsStore.Shared;

    public bool CanWrite => client is not null;

    public async Task<string> BlockAsync(string appName, string? path, FirewallDirection direction)
    {
        if (client is null)
        {
            return "Firewall writes require the local service.";
        }

        if (string.IsNullOrWhiteSpace(path) || path == "—")
        {
            return "The executable path is not readable; a path-bound rule cannot be created.";
        }

        if (ShieldProcessFilter.IsCriticalSystemProcess(appName, path))
        {
            return $"Blocked rule refused for {appName}: blocking a core system or IronShroud process can interrupt DNS, DHCP, Windows Update or essential connectivity.";
        }

        var directionText = direction == FirewallDirection.Outbound ? "outbound" : "inbound";
        var confirmed = await ui.ConfirmAsync(
            "IronShroud firewall write",
            $"Create a {PlatformText.Firewall} block rule for {appName} ({directionText})?\n\n" +
            "The rule is owned by IronShroud and can be removed from the Firewall page.",
            "Create rule",
            destructive: true,
            CancellationToken.None).ConfigureAwait(true);

        if (!confirmed)
        {
            return "Block cancelled.";
        }

        var defaults = _defaults.Load();
        var profiles = defaults.Profiles == FirewallProfile.None ? FirewallProfile.All : defaults.Profiles;
        var protocol = defaults.Protocol;
        var ports = protocol == NetworkProtocol.Any ? null : defaults.RemotePorts;

        var spec = new RuleSpec
        {
            ManagedRuleId = RuleIdentity.ForApp(path, direction),
            AppPath = path,
            Direction = direction,
            Action = FirewallAction.Block,
            Profiles = profiles,
            Protocol = protocol,
            RemoteAddresses = SplitAddresses(defaults.RemoteAddresses),
            RemotePorts = string.IsNullOrWhiteSpace(ports) ? null : ports,
            CreatedBy = Environment.UserName,
            Description = $"IronShroud block for {appName}",
        };

        try
        {
            var result = await client
                .SendAsync<RuleApplyResult>(IpcCommandTypes.RuleApply, spec, CancellationToken.None)
                .ConfigureAwait(true);

            return result.Success && result.State != RuleState.Pending
                ? $"Block applied for {appName} ({directionText}); verified at {result.VerifiedUtc:HH:mm:ss}."
                : RuleApplyResultText.Describe(result, "Block");
        }
        catch (ServiceUnavailableException exception)
        {
            return exception.Message;
        }
#pragma warning disable CA1031 // Row actions must report an IPC failure instead of crashing.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            return $"Block failed: {exception.Message}";
        }
    }

    public Task<string> EndProcessAsync(string appName, int processId)
    {
        if (processId <= 0)
        {
            return Task.FromResult("This row has no live PID to end.");
        }

        var targets = ProcessTerminationTarget.Capture([processId]);
        return EndScopedAsync(
            title: "End process (PID)",
            confirmLabel: "End process",
            cancelStatus: "End process cancelled.",
            body: $"End process {appName} (PID {processId})?\n\nUnsaved work in that process will be lost.",
            targets: targets,
            targetDescription: $"{appName} (PID {processId})");
    }

    public Task<string> EndApplicationAsync(string appName, IReadOnlyList<int> processIds)
    {
        var liveIds = processIds.Where(pid => pid > 0).Distinct().ToArray();
        if (liveIds.Length == 0)
        {
            return Task.FromResult("This application has no live processes to end.");
        }

        var targets = ProcessTerminationTarget.Capture(liveIds);
        var pidList = string.Join(", ", liveIds);
        return EndScopedAsync(
            title: "End application",
            confirmLabel: "End application",
            cancelStatus: "End application cancelled.",
            body: $"End all running processes for {appName} (PID {pidList})?\n\nUnsaved work in those processes will be lost.",
            targets: targets,
            targetDescription: appName);
    }

    public Task<string> EndTaskAsync(string appName, IReadOnlyList<int> processIds) =>
        processIds.Count == 1
            ? EndProcessAsync(appName, processIds[0])
            : EndApplicationAsync(appName, processIds);

    private async Task<string> EndScopedAsync(
        string title,
        string confirmLabel,
        string cancelStatus,
        string body,
        IReadOnlyList<ProcessTerminationTarget> targets,
        string targetDescription)
    {
        var confirmed = await ui.ConfirmAsync(
            title,
            body,
            confirmLabel,
            destructive: true,
            CancellationToken.None).ConfigureAwait(true);

        if (!confirmed)
        {
            return cancelStatus;
        }

        var ended = processes.EndProcesses(targets);
        return ended == 0
            ? $"No process could be ended for {targetDescription}. It may already have exited, been replaced, or access was denied."
            : $"Ended {ended} process(es) for {targetDescription}.";
    }

    private static string[] SplitAddresses(string value) =>
        value.Split(
            [',', ';', ' '],
            StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
