// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using LockTier.Contracts.Neural;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

[CollectionDefinition("R112DWarmEndpoint", DisableParallelization = true)]
public sealed class R112DWarmEndpointFixture
{
}

internal static class R112DJson
{
    public static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);
    public static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };
}

internal sealed record MockNeuralRequest(
    string Method,
    string Path,
    IReadOnlyDictionary<string, string> Headers,
    string Body,
    string? Token);

internal sealed record MockNeuralResponse(
    int StatusCode,
    string Body,
    int DelayMs = 0,
    bool ResetConnection = false);

internal sealed class LoopbackMockNeuralServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _acceptLoop;
    private readonly Func<MockNeuralRequest, MockNeuralResponse> _handler;
    private readonly ConcurrentQueue<MockNeuralRequest> _requests = new();
    private readonly ConcurrentBag<Task> _clientTasks = new();
    private int _requestCount;

    public int Port { get; }

    public int RequestCount => Volatile.Read(ref _requestCount);

    public IReadOnlyList<MockNeuralRequest> Requests => _requests.ToArray();

    public void ResetCounters()
    {
        Interlocked.Exchange(ref _requestCount, 0);
        while (_requests.TryDequeue(out _))
        {
        }
    }

    public LoopbackMockNeuralServer(Func<MockNeuralRequest, MockNeuralResponse> handler)
    {
        _handler = handler;
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start(256);
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    private async Task AcceptLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
            {
                break;
            }

            _clientTasks.Add(Task.Run(() => HandleClientAsync(client)));
        }
    }

    private async Task HandleClientAsync(TcpClient client)
    {
        try
        {
            using (client)
            {
                client.NoDelay = true;
                var stream = client.GetStream();
                var buffer = new byte[8192];
                using var headerBuffer = new MemoryStream();
                var headerEnd = -1;
                while (headerEnd < 0)
                {
                    var read = await stream.ReadAsync(buffer.AsMemory(), _cts.Token).ConfigureAwait(false);
                    if (read <= 0) return;
                    headerBuffer.Write(buffer, 0, read);
                    if (headerBuffer.Length > 128 * 1024) return;
                    headerEnd = FindHeaderEnd(headerBuffer.GetBuffer(), (int)headerBuffer.Length);
                }

                var headerBytes = headerBuffer.ToArray();
                var headerText = Encoding.ASCII.GetString(headerBytes, 0, headerEnd);
                var lines = headerText.Split("\r\n", StringSplitOptions.None);
                var requestLine = lines[0].Split(' ');
                var method = requestLine.Length > 0 ? requestLine[0] : string.Empty;
                var path = requestLine.Length > 1 ? requestLine[1] : string.Empty;
                var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                for (var i = 1; i < lines.Length; i++)
                {
                    var colon = lines[i].IndexOf(':');
                    if (colon <= 0) continue;
                    headers[lines[i][..colon].Trim()] = lines[i][(colon + 1)..].Trim();
                }

                var contentLength = 0;
                if (headers.TryGetValue("Content-Length", out var contentLengthText) &&
                    !int.TryParse(contentLengthText, out contentLength))
                {
                    contentLength = 0;
                }

                contentLength = Math.Clamp(contentLength, 0, 1024 * 1024);
                var bodyBytes = new byte[contentLength];
                var already = Math.Min(headerBytes.Length - (headerEnd + 4), contentLength);
                if (already > 0)
                {
                    Buffer.BlockCopy(headerBytes, headerEnd + 4, bodyBytes, 0, already);
                }

                var totalRead = Math.Max(already, 0);
                while (totalRead < contentLength)
                {
                    var read = await stream.ReadAsync(bodyBytes.AsMemory(totalRead, contentLength - totalRead), _cts.Token).ConfigureAwait(false);
                    if (read <= 0) break;
                    totalRead += read;
                }

                var body = Encoding.UTF8.GetString(bodyBytes, 0, totalRead);
                var request = new MockNeuralRequest(
                    method,
                    path,
                    headers,
                    body,
                    headers.TryGetValue("X-LockTier-Neural-Token", out var token) ? token : null);
                Interlocked.Increment(ref _requestCount);
                _requests.Enqueue(request);

                var response = _handler(request);
                if (response.DelayMs > 0)
                {
                    await Task.Delay(response.DelayMs, _cts.Token).ConfigureAwait(false);
                }

                if (response.ResetConnection)
                {
                    try
                    {
                        client.Client.LingerState = new LingerOption(true, 0);
                    }
                    catch
                    {
                    }

                    return;
                }

                var bodyOut = Encoding.UTF8.GetBytes(response.Body);
                var reason = response.StatusCode switch
                {
                    200 => "OK",
                    401 => "Unauthorized",
                    500 => "Internal Server Error",
                    _ => "Status",
                };
                var responseHead = $"HTTP/1.1 {response.StatusCode} {reason}\r\n" +
                                   "Content-Type: application/json\r\n" +
                                   $"Content-Length: {bodyOut.Length}\r\n" +
                                   "Connection: close\r\n\r\n";
                var headBytes = Encoding.ASCII.GetBytes(responseHead);
                await stream.WriteAsync(headBytes, _cts.Token).ConfigureAwait(false);
                if (bodyOut.Length > 0)
                {
                    await stream.WriteAsync(bodyOut, _cts.Token).ConfigureAwait(false);
                }

                await stream.FlushAsync(_cts.Token).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException)
        {
        }
    }

    private static int FindHeaderEnd(byte[] buffer, int length)
    {
        for (var i = 0; i + 3 < length; i++)
        {
            if (buffer[i] == '\r' && buffer[i + 1] == '\n' && buffer[i + 2] == '\r' && buffer[i + 3] == '\n')
            {
                return i;
            }
        }

        return -1;
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        try
        {
            _listener.Stop();
        }
        catch
        {
        }

        try
        {
            await _acceptLoop.ConfigureAwait(false);
        }
        catch
        {
        }

        try
        {
            await Task.WhenAll(_clientTasks.ToArray()).WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        }
        catch
        {
        }

        _cts.Dispose();
    }
}

internal static class R112DTestSupport
{
    public static readonly string ValidToken = new('a', 64);
    public static readonly string OtherValidToken = new('b', 64);

    public const string BenignScoreJson =
        """{"riskScore":0.05,"advisory":false,"highConfidence":false,"family":"benign","concepts":[],"latencyMs":1.0}""";

    public const string HighConfidenceScoreJson =
        """{"riskScore":0.97,"advisory":true,"highConfidence":true,"family":"clickfix_lure","concepts":["clickfix_pipe_or_lure"],"latencyMs":1.0}""";

    public const string EscalationScoreJson =
        """{"riskScore":0.62,"advisory":false,"highConfidence":false,"family":"clickfix_lolbin","concepts":["remote_download_exec"],"latencyMs":1.8,"escalationPayload":{"encoderVersion":"1.1.0","embeddingsBase64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","scales":[0.025],"dts":[0.5]}}""";

    public static NormalizedBehaviorEvent NewEvent(string text = "tools/call read_file {\"path\":\"src/Program.cs\"}")
        => new(
            EntityId: "r112d-entity",
            Surface: "mcp_agent_tool",
            AppFamily: "mcp-fs",
            ParentClass: "ai_agent",
            Text: text,
            McpSchemaPinned: true);

    public static string CreateHardenedRoot()
    {
        var root = Path.Combine(Path.GetTempPath(), $"r112d-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        HardenDirectory(root);
        return root;
    }

    public static void HardenDirectory(string directory)
    {
        if (OperatingSystem.IsWindows())
        {
            var info = new DirectoryInfo(directory);
            var security = info.GetAccessControl();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            using var identity = WindowsIdentity.GetCurrent();
            var currentUser = identity.User ?? throw new InvalidOperationException("Current Windows user SID unavailable.");
            security.AddAccessRule(new FileSystemAccessRule(
                currentUser,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            info.SetAccessControl(security);
        }
        else
        {
            File.SetUnixFileMode(
                directory,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    public static void HardenFile(string file)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    public static DateTimeOffset FreshStartedUtc()
    {
        using var process = Process.GetCurrentProcess();
        var start = new DateTimeOffset(process.StartTime.ToUniversalTime(), TimeSpan.Zero);
        var candidate = start.AddMilliseconds(250);
        var now = DateTimeOffset.UtcNow;
        if (candidate > now)
        {
            candidate = now;
        }

        return candidate;
    }

    public static void WriteDescriptor(
        string path,
        int port,
        string token = "",
        int? processId = null,
        DateTimeOffset? startedUtc = null,
        string? rawJsonOverride = null)
    {
        var directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var json = rawJsonOverride ?? JsonSerializer.Serialize(new
        {
            port,
            token = string.IsNullOrEmpty(token) ? ValidToken : token,
            processId = processId ?? Environment.ProcessId,
            startedUtc = (startedUtc ?? FreshStartedUtc()).ToUniversalTime().ToString("O"),
        }, R112DJson.Web);
        File.WriteAllText(path, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    public static string SidecarImageName()
        => OperatingSystem.IsWindows() ? "locktier-neurald.exe" : "locktier-neurald";

    public static void SetProcessResolverHook(Func<int, string?>? resolver)
    {
        var property = typeof(NeuralGuardClient).GetProperty(
            "EndpointProcessImageResolverForTests",
            BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public);
        property?.SetValue(null, resolver);
    }

    public static void EnableNeuraldProcessHook()
        => SetProcessResolverHook(_ => SidecarImageName());

    public static void ClearProcessResolverHook()
        => SetProcessResolverHook(null);

    public static string TryGetEnvironment(string name)
        => Environment.GetEnvironmentVariable(name) ?? string.Empty;
}
