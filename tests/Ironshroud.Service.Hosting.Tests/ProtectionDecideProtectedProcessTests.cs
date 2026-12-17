// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using System.Text.Json;
using Ironshroud.Contracts.Ipc;
using Ironshroud.Contracts.Monitoring;
using Ironshroud.Contracts.Protection;
using Ironshroud.Core.Protection;
using Ironshroud.Service.Hosting.Ipc;

namespace Ironshroud.Service.Hosting.Tests;

/// <summary>
/// The service applies the desktop's protected-process list to <c>protection.decide</c>: a block
/// decision for a core OS process, a system path or Ironshroud itself is refused with an error before
/// the handler runs, whatever an IPC caller with write access sends.
/// </summary>
public sealed class ProtectionDecideProtectedProcessTests
{
    private const string Actor = "S-1-5-21-test";

    /// <summary>A protected path native to the test host, named with a harmless file name.</summary>
    private static string ProtectedPath =>
        OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "dnsapi-helper.exe")
            : OperatingSystem.IsMacOS()
                ? "/usr/sbin/helper-tool"
                : ProtectedProcesses.LinuxImageDirectory + "/ironshroudd";

    private static string OrdinaryPath =>
        OperatingSystem.IsWindows() ? @"C:\Tools\curl.exe" : "/opt/tools/curl";

    [Fact]
    public async Task Block_for_a_critical_process_name_is_refused_and_the_handler_never_runs()
    {
        var calls = new List<ProtectionDecideRequest>();

        var response = await SendAsync(
            calls,
            new ProtectionDecideRequest
            {
                AppName = "svchost.exe",
                AppPath = OperatingSystem.IsWindows() ? @"C:\Windows\System32\svchost.exe" : "/opt/svc/svchost.exe",
                Action = ProtectionDecisionAction.Block,
            });

        Assert.False(response.Ok);
        Assert.Equal(IpcErrorCodes.InvalidRequest, response.Error!.Code);
        Assert.Contains("Block refused for svchost.exe", response.Error.Message, StringComparison.Ordinal);
        Assert.Empty(calls);
    }

    [Fact]
    public async Task Block_for_a_protected_path_is_refused_even_with_an_innocent_name()
    {
        var calls = new List<ProtectionDecideRequest>();

        var response = await SendAsync(
            calls,
            new ProtectionDecideRequest
            {
                AppName = "helper",
                AppPath = ProtectedPath,
                Action = ProtectionDecisionAction.Block,
            });

        Assert.False(response.Ok);
        Assert.Equal(IpcErrorCodes.InvalidRequest, response.Error!.Code);
        Assert.Empty(calls);
    }

    [Fact]
    public async Task Allow_for_a_protected_path_still_reaches_the_controller()
    {
        var calls = new List<ProtectionDecideRequest>();

        var response = await SendAsync(
            calls,
            new ProtectionDecideRequest
            {
                AppName = "svchost.exe",
                AppPath = ProtectedPath,
                Action = ProtectionDecisionAction.Allow,
            });

        Assert.True(response.Ok);
        Assert.Single(calls);
    }

    [Fact]
    public async Task Block_for_an_ordinary_executable_reaches_the_controller()
    {
        var calls = new List<ProtectionDecideRequest>();

        var response = await SendAsync(
            calls,
            new ProtectionDecideRequest
            {
                AppName = "curl",
                AppPath = OrdinaryPath,
                Action = ProtectionDecisionAction.Block,
            });

        Assert.True(response.Ok);
        var call = Assert.Single(calls);
        Assert.Equal(OrdinaryPath, call.AppPath);
    }

    private static async Task<IpcResponse> SendAsync(
        List<ProtectionDecideRequest> calls,
        ProtectionDecideRequest request)
    {
        var dispatcher = new IpcRequestDispatcher(
            new IpcRequestHandlers
            {
                SnapshotProvider = () => (ConnectionSnapshot?)null,
                HealthProvider = () => new ServiceHealth
                {
                    Status = "Running",
                    UptimeSeconds = 1,
                    SourceName = "test",
                    PollIntervalSeconds = 2,
                    ConnectionCount = 0,
                    ProcessCount = 0,
                },
                ProtectionDecide = (decide, actor, _) =>
                {
                    calls.Add(decide);
                    return Task.FromResult(new ProtectionStatus
                    {
                        Enabled = true,
                        ServiceElevated = true,
                        WriteGateOpen = true,
                        AccountName = actor,
                        DefaultPolicy = "ask",
                        Pending = [],
                        Decisions = [],
                        AgentPaths = [],
                    });
                },
            },
            writeGateOpen: () => true);

        var envelope = new IpcEnvelope
        {
            Type = IpcCommandTypes.ProtectionDecide,
            Payload = JsonSerializer.SerializeToElement(request, IpcJson.Options),
        };
        var input = new MemoryStream(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(envelope, IpcJson.Options) + "\n"));
        var output = new MemoryStream();
        await using var stream = new DuplexStream(input, output);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await dispatcher.HandleConnectionAsync(stream, new IpcCaller(Actor, CanWrite: true), cts.Token);

        var line = Encoding.UTF8.GetString(output.ToArray()).Split('\n', StringSplitOptions.RemoveEmptyEntries).Single();
        return JsonSerializer.Deserialize<IpcResponse>(line, IpcJson.Options)!;
    }

    /// <summary>Reads the request from one buffer and records the response in another.</summary>
    private sealed class DuplexStream(Stream input, Stream output) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() => output.Flush();

        public override int Read(byte[] buffer, int offset, int count) => input.Read(buffer, offset, count);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            input.ReadAsync(buffer, cancellationToken);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => output.Write(buffer, offset, count);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            output.WriteAsync(buffer, cancellationToken);
    }
}
