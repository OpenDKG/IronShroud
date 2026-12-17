// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net.Sockets;
using Ironshroud.Contracts.Firewall;
using Ironshroud.Core.Firewall;

namespace Ironshroud.Service;

/// <summary>Outcome of a live OS-level firewall boundary canary self-test.</summary>
public sealed record OsCanaryResult(
    bool Passed,
    bool RuleApplied,
    bool VerifiedInOs,
    bool SocketBlockedByOs,
    bool CleanedUp,
    string? SocketError,
    string Summary);

/// <summary>
/// Live OS Boundary Canary self-test.
/// Proves that the host OS firewall (Windows Firewall WFP / Linux nftables / macOS PF) actually
/// enforces an outbound block rule rather than relying solely on user-space policy claims:
/// 1. Applies a temporary outbound Block rule for the current executable to RFC 5737 TEST-NET-3
///    (<c>203.0.113.1:443</c> — documentation-only IP, zero production traffic).
/// 2. Reads the rule back from the OS firewall (<c>VerifyAsync</c>) to confirm <c>PresentInOs</c>.
/// 3. Attempts a short TCP connect to verify the OS kernel/firewall actively blocks the socket.
/// 4. Unconditionally removes the temporary canary rule in <c>finally</c>.
/// </summary>
public sealed class OsBoundaryCanary
{
    public const string CanaryRemoteAddress = "203.0.113.1";
    public const int CanaryRemotePort = 443;

    private static readonly TimeSpan DefaultConnectTimeout = TimeSpan.FromMilliseconds(800);

    private readonly FirewallRuleCoordinator _coordinator;
    private readonly Func<string, int, TimeSpan, CancellationToken, Task<(bool Blocked, string? Error)>> _socketProbe;
    private readonly Func<string?> _executablePathProvider;

    public OsBoundaryCanary(
        FirewallRuleCoordinator coordinator,
        Func<string, int, TimeSpan, CancellationToken, Task<(bool Blocked, string? Error)>>? socketProbe = null,
        Func<string?>? executablePathProvider = null)
    {
        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        _socketProbe = socketProbe ?? DefaultSocketProbeAsync;
        _executablePathProvider = executablePathProvider ?? (() => Environment.ProcessPath);
    }

    public async Task<OsCanaryResult> RunAsync(string actor, CancellationToken cancellationToken)
    {
        var appPath = _executablePathProvider();
        if (string.IsNullOrWhiteSpace(appPath))
        {
            return new OsCanaryResult(
                Passed: false,
                RuleApplied: false,
                VerifiedInOs: false,
                SocketBlockedByOs: false,
                CleanedUp: true,
                SocketError: null,
                Summary: "OS canary could not determine the current executable path.");
        }

        var ruleId = Guid.NewGuid();
        var spec = new RuleSpec
        {
            ManagedRuleId = ruleId,
            AppPath = appPath,
            Direction = FirewallDirection.Outbound,
            Action = FirewallAction.Block,
            Profiles = FirewallProfile.All,
            Protocol = NetworkProtocol.Tcp,
            RemoteAddresses = [CanaryRemoteAddress],
            RemotePorts = CanaryRemotePort.ToString(System.Globalization.CultureInfo.InvariantCulture),
            CreatedBy = string.IsNullOrWhiteSpace(actor) ? "Ironshroud OS Canary" : actor,
            Description = "Ironshroud temporary OS boundary canary self-test (auto-removed)",
        };

        var ruleApplied = false;
        var verifiedInOs = false;
        var socketBlocked = false;
        string? socketError = null;
        var cleanedUp = true;

        try
        {
            var apply = await _coordinator.ApplyAsync(spec, spec.CreatedBy, cancellationToken).ConfigureAwait(false);
            ruleApplied = apply.Success;
            if (!ruleApplied)
            {
                return new OsCanaryResult(
                    Passed: false,
                    RuleApplied: false,
                    VerifiedInOs: false,
                    SocketBlockedByOs: false,
                    CleanedUp: true,
                    SocketError: null,
                    Summary: $"OS canary rule could not be applied: {apply.ErrorMessage ?? "unknown error"}.");
            }

            var verify = await _coordinator.VerifyAsync(ruleId, cancellationToken).ConfigureAwait(false);
            verifiedInOs = verify.PresentInOs;

            var probe = await _socketProbe(CanaryRemoteAddress, CanaryRemotePort, DefaultConnectTimeout, cancellationToken)
                .ConfigureAwait(false);
            socketBlocked = probe.Blocked;
            socketError = probe.Error;
        }
        finally
        {
            if (ruleApplied)
            {
                try
                {
                    var remove = await _coordinator.RemoveAsync(ruleId, spec.CreatedBy, CancellationToken.None)
                        .ConfigureAwait(false);
                    cleanedUp = remove.Success;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
                {
                    cleanedUp = false;
                }
            }
        }

        var passed = ruleApplied && verifiedInOs && socketBlocked && cleanedUp;
        var summary = passed
            ? $"OS Boundary Canary PASSED: rule verified in OS firewall and outbound TCP probe to {CanaryRemoteAddress}:{CanaryRemotePort} was actively blocked ({socketError ?? "blocked"})."
            : $"OS Boundary Canary FAILED (applied={ruleApplied}, verifiedInOs={verifiedInOs}, socketBlocked={socketBlocked}, cleanedUp={cleanedUp}, detail={socketError ?? "none"}).";

        return new OsCanaryResult(passed, ruleApplied, verifiedInOs, socketBlocked, cleanedUp, socketError, summary);
    }

    private static async Task<(bool Blocked, string? Error)> DefaultSocketProbeAsync(
        string host,
        int port,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        using var tcp = new TcpClient();
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        linked.CancelAfter(timeout);

        try
        {
            await tcp.ConnectAsync(host, port, linked.Token).ConfigureAwait(false);
            return (false, "Connected unexpectedly");
        }
        catch (SocketException ex)
        {
            // On Windows WFP, outbound firewall blocks immediately return SocketError.AccessDenied (WSAEACCES).
            // On Linux nftables / macOS PF, drops manifest as AccessDenied, PermissionDenied, NetworkUnreachable, or TimedOut.
            return (true, ex.SocketErrorCode.ToString());
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return (true, "TimedOut");
        }
    }
}
