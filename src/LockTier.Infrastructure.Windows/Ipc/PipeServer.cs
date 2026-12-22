// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO.Pipes;
using LockTier.Contracts.Firewall;
using LockTier.Contracts.History;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Monitoring;
using LockTier.Contracts.NetworkRecovery;
using LockTier.Contracts.Privacy;
using LockTier.Contracts.Protection;
using LockTier.Contracts.Threat;
using LockTier.Core.Firewall;
using LockTier.Service.Hosting.Ipc;

namespace LockTier.Infrastructure.Windows.Ipc;

/// <summary>
/// Local-only Named Pipe server. The DACL is explicit, the client SID is verified after connect,
/// messages are bounded and only named commands are dispatched. There is no generic exec path.
/// The request loop itself is the portable <see cref="IpcRequestDispatcher"/>.
/// </summary>
public sealed class PipeServer
{
    // G2: Raise pipe concurrency headroom so bursty or stalled same-user clients cannot starve UI health checks.
    private const int MaxConcurrentClients = 32;

    private const int BufferSize = 64 * 1024;

    // Same-user read-only processes must not be able to occupy every pipe slot and starve the
    // desktop app and host-hook callers (whose enforcement adapter fails open when the service is
    // unreachable): cap concurrent read-only connections per SID.
    private const int MaxReadOnlyClientsPerSid = 8;

    private readonly object _readOnlyGate = new();

    private readonly Dictionary<string, int> _readOnlyBySid = new(StringComparer.OrdinalIgnoreCase);

    private readonly string _pipeName;

    private readonly string _allowedSid;

    private readonly IpcRequestDispatcher _dispatcher;

    private readonly Action<string>? _log;

    internal Func<string, string?, bool, IpcCaller>? CallerFactoryForTesting { get; set; }

    public PipeServer(
        string pipeName,
        string allowedSid,
        Func<ConnectionSnapshot?> snapshotProvider,
        Func<ServiceHealth> healthProvider,
        Func<HistoryQuery, CancellationToken, Task<HistoryPage>>? historyQuery = null,
        Func<ThroughputHistoryQuery, CancellationToken, Task<ThroughputHistory>>? throughputHistory = null,
        Func<CancellationToken, Task<FirewallRulesSnapshot>>? rulesQuery = null,
        Func<RuleSpec, string, CancellationToken, Task<RuleApplyResult>>? ruleApply = null,
        Func<Guid, string, CancellationToken, Task<RuleApplyResult>>? ruleRemove = null,
        Func<Guid, CancellationToken, Task<EffectiveRuleReport>>? ruleVerify = null,
        Func<CancellationToken, Task<PrivacyShieldStatus>>? privacyStatus = null,
        Func<PrivacyShieldSettings, CancellationToken, Task<PrivacyShieldStatus>>? privacyConfigure = null,
        Func<CancellationToken, Task<PrivacyShieldStatus>>? privacySourcesUpdate = null,
        Func<CancellationToken, Task<PrivacyShieldStatus>>? privacyHistoryClear = null,
        Func<CancellationToken, Task<ProtectionStatus>>? protectionStatus = null,
        Func<ProtectionEnableRequest, string, CancellationToken, Task<ProtectionStatus>>? protectionEnable = null,
        Func<string, CancellationToken, Task<ProtectionStatus>>? protectionDisable = null,
        Func<ProtectionDecideRequest, string, CancellationToken, Task<ProtectionStatus>>? protectionDecide = null,
        Func<ProtectionDismissRequest, CancellationToken, Task<ProtectionStatus>>? protectionDismiss = null,
        Func<ProtectionLockdownRequest, string, CancellationToken, Task<ProtectionStatus>>? protectionLockdown = null,
        Func<CancellationToken, Task<ThreatShareQueueStatus>>? threatShareStatus = null,
        Func<ThreatShareEnqueueRequest, CancellationToken, Task<ThreatShareQueueStatus>>? threatShareEnqueue = null,
        Func<ThreatShareVerifyRequest, CancellationToken, Task<ThreatShareQueueStatus>>? threatShareVerify = null,
        Func<ThreatShareDismissRequest, CancellationToken, Task<ThreatShareQueueStatus>>? threatShareDismiss = null,
        Func<ThreatShareRecordRequest, CancellationToken, Task<ThreatShareQueueStatus>>? threatShareRecord = null,
        Func<string, CancellationToken, Task<NetworkRecoveryCaptureResult>>? networkRecoveryCapture = null,
        Func<string, CancellationToken, Task<NetworkRecoveryRestoreResult>>? networkRecoveryRestore = null,
        Func<CancellationToken, Task<EnforcementStatusDto>>? enforcementStatus = null,
        Func<EnforcementEvaluateRequest, string, CancellationToken, Task<EnforcementVerdictDto>>? enforcementEvaluate = null,
        Func<CancellationToken, Task<EnforcementReceiptsSnapshotDto>>? enforcementReceipts = null,
        Action<string>? log = null)
        : this(
            pipeName,
            allowedSid,
            new IpcRequestHandlers
            {
                SnapshotProvider = snapshotProvider,
                HealthProvider = healthProvider,
                HistoryQuery = historyQuery,
                ThroughputHistory = throughputHistory,
                RulesQuery = rulesQuery,
                RuleApply = ruleApply,
                RuleRemove = ruleRemove,
                RuleVerify = ruleVerify,
                PrivacyStatus = privacyStatus,
                PrivacyConfigure = privacyConfigure,
                PrivacySourcesUpdate = privacySourcesUpdate,
                PrivacyHistoryClear = privacyHistoryClear,
                ProtectionStatus = protectionStatus,
                ProtectionEnable = protectionEnable,
                ProtectionDisable = protectionDisable,
                ProtectionDecide = protectionDecide,
                ProtectionDismiss = protectionDismiss,
                ProtectionLockdown = protectionLockdown,
                ThreatShareStatus = threatShareStatus,
                ThreatShareEnqueue = threatShareEnqueue,
                ThreatShareVerify = threatShareVerify,
                ThreatShareDismiss = threatShareDismiss,
                ThreatShareRecord = threatShareRecord,
                NetworkRecoveryCapture = networkRecoveryCapture,
                NetworkRecoveryRestore = networkRecoveryRestore,
                EnforcementStatus = enforcementStatus,
                EnforcementEvaluate = enforcementEvaluate,
                EnforcementReceipts = enforcementReceipts,
            },
            log)
    {
    }

    public PipeServer(
        string pipeName,
        string allowedSid,
        IpcRequestHandlers handlers,
        Action<string>? log = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);
        ArgumentException.ThrowIfNullOrWhiteSpace(allowedSid);
        ArgumentNullException.ThrowIfNull(handlers);
        ArgumentNullException.ThrowIfNull(handlers.SnapshotProvider, nameof(handlers.SnapshotProvider));
        ArgumentNullException.ThrowIfNull(handlers.HealthProvider, nameof(handlers.HealthProvider));

        _pipeName = pipeName;
        _allowedSid = allowedSid;
        _log = log;
        _dispatcher = new IpcRequestDispatcher(handlers, () => FirewallWriteGate.IsOpen, log);
    }

    public PipeServer(
        string pipeName,
        string allowedSid,
        IpcRequestDispatcher dispatcher,
        Action<string>? log = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);
        ArgumentException.ThrowIfNullOrWhiteSpace(allowedSid);

        _pipeName = pipeName;
        _allowedSid = allowedSid;
        _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));
        _log = log;
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        using var concurrency = new SemaphoreSlim(MaxConcurrentClients, MaxConcurrentClients);
        var handlers = new List<Task>();
        var firstInstance = true;

        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                await concurrency.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            NamedPipeServerStream server;

            try
            {
                server = CreateServer(firstInstance);
                firstInstance = false;
            }
            catch (Exception exception) when (
                exception is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
            {
                concurrency.Release();
                var prefix = firstInstance
                    ? "[SECURITY] Pipe server failed exclusive FirstPipeInstance bind (possible pipe squatting or existing instance)"
                    : "Pipe server could not start";
                _log?.Invoke($"{prefix}: {exception.Message}");
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                continue;
            }

            try
            {
                await server.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                concurrency.Release();
                await server.DisposeAsync().ConfigureAwait(false);
                break;
            }
            catch (IOException exception)
            {
                concurrency.Release();
                _log?.Invoke($"Pipe connection failed: {exception.Message}");
                await server.DisposeAsync().ConfigureAwait(false);
                continue;
            }

            // Ownership moves to the handler; the accept loop immediately creates the next instance.
            handlers.RemoveAll(handler => handler.IsCompleted);
            handlers.Add(HandleClientAsync(server, concurrency, cancellationToken));
        }

        // Return only when the client instances are closed too: while one is open, a new pipe of
        // this name keeps the old security descriptor.
        try
        {
            await Task.WhenAll(handlers).WaitAsync(TimeSpan.FromSeconds(5), CancellationToken.None).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            _log?.Invoke("Pipe clients did not close within 5 seconds.");
        }
    }

    private NamedPipeServerStream CreateServer(bool firstInstance) =>
        NamedPipeServerStreamAcl.Create(
            _pipeName,
            PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte,
            firstInstance
                ? PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance
                : PipeOptions.Asynchronous,
            BufferSize,
            BufferSize,
            PipeSecurityFactory.Create(_allowedSid));

    private async Task HandleClientAsync(
        NamedPipeServerStream server,
        SemaphoreSlim concurrency,
        CancellationToken cancellationToken)
    {
        try
        {
            await using (server.ConfigureAwait(false))
            {
                var (clientSid, clientImagePath, isElevatedAdmin) = PipeClientIdentity.TryGetClientIdentity(server.SafePipeHandle);
                if (!string.Equals(clientSid, _allowedSid, StringComparison.OrdinalIgnoreCase))
                {
                    _log?.Invoke($"Rejected pipe client with SID '{clientSid ?? "unknown"}'.");
                    return;
                }

                var caller = CallerFactoryForTesting?.Invoke(clientSid!, clientImagePath, isElevatedAdmin)
                    ?? WindowsPipeCaller.ForPeer(clientSid!, clientImagePath, AppContext.BaseDirectory, isElevatedAdmin);
                var holdsReadOnlySlot = false;
                if (!caller.CanWrite)
                {
                    if (!TryAcquireReadOnlySlot(clientSid!))
                    {
                        _log?.Invoke(
                            $"Rejected read-only pipe client '{clientImagePath ?? "unknown"}': more than {MaxReadOnlyClientsPerSid} concurrent read-only connections for this SID.");
                        return;
                    }

                    holdsReadOnlySlot = true;
                    _log?.Invoke($"Admitted same-user pipe client '{clientImagePath ?? "unknown"}' as read-only.");
                }

                try
                {
                    await _dispatcher
                        .HandleConnectionAsync(server, caller, cancellationToken)
                        .ConfigureAwait(false);
                }
                finally
                {
                    if (holdsReadOnlySlot)
                    {
                        ReleaseReadOnlySlot(clientSid!);
                    }
                }
            }
        }
        catch (Exception exception) when (exception is IOException or OperationCanceledException or ObjectDisposedException)
        {
            // Client disconnected or server is shutting down; avoid unobserved task faults.
        }
        finally
        {
            try
            {
                concurrency.Release();
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    private bool TryAcquireReadOnlySlot(string sid)
    {
        lock (_readOnlyGate)
        {
            var active = _readOnlyBySid.GetValueOrDefault(sid);
            if (active >= MaxReadOnlyClientsPerSid)
            {
                return false;
            }

            _readOnlyBySid[sid] = active + 1;
            return true;
        }
    }

    private void ReleaseReadOnlySlot(string sid)
    {
        lock (_readOnlyGate)
        {
            if (!_readOnlyBySid.TryGetValue(sid, out var active))
            {
                return;
            }

            if (active <= 1)
            {
                _readOnlyBySid.Remove(sid);
            }
            else
            {
                _readOnlyBySid[sid] = active - 1;
            }
        }
    }
}
