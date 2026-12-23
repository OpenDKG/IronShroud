// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Monitoring;
using LockTier.Service.Hosting.Ipc;
using Xunit;

namespace LockTier.Service.Hosting.Tests;

public sealed class IpcFrameFloodHardeningTests
{
    private static IpcRequestDispatcher NewDispatcher(Action? onWriteHandler = null)
    {
        return new IpcRequestDispatcher(
            new IpcRequestHandlers
            {
                SnapshotProvider = () => null,
                HealthProvider = () => new ServiceHealth
                {
                    Status = "Running",
                    UptimeSeconds = 1,
                    SourceName = "test",
                    PollIntervalSeconds = 1,
                    ConnectionCount = 7,
                    ProcessCount = 2,
                    LastError = "internal detail",
                    Limitations = ["limitation-detail"],
                },
                PrivacyConfigure = (_, _) =>
                {
                    onWriteHandler?.Invoke();
                    throw new InvalidOperationException("privacy handler must not be reached");
                },
            },
            writeGateOpen: () => true);
    }

    private static string Envelope(string type) =>
        JsonSerializer.Serialize(new IpcEnvelope { Type = type }, IpcJson.Options);

    private static List<IpcResponse> Responses(DuplexStream stream) =>
        Encoding.UTF8.GetString(stream.Written)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(line => JsonSerializer.Deserialize<IpcResponse>(line, IpcJson.Options)!)
            .ToList();

    [Fact]
    public async Task Duplicate_json_keys_in_envelopes_and_payloads_are_rejected_fail_closed()
    {
        var dispatchCount = 0;
        var dispatcher = NewDispatcher(() => Interlocked.Increment(ref dispatchCount));
        string[] ambiguousLines =
        [
            """{"type":"capabilities","type":"serviceHealth"}""",
            """{"type":"capabilities","Type":"capabilities"}""",
            """{"type":"capabilities","payload":{"a":1,"a":2}}""",
        ];

        foreach (var line in ambiguousLines)
        {
            using var stream = new DuplexStream(Encoding.UTF8.GetBytes(line + "\n"));
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await dispatcher.HandleConnectionAsync(stream, new IpcCaller("S-1-5-21-test", CanWrite: true), cts.Token);

            var response = Assert.Single(Responses(stream));
            Assert.False(response.Ok);
            Assert.Equal(IpcErrorCodes.InvalidRequest, response.Error!.Code);
            Assert.Contains("Duplicate JSON object keys", response.Error.Message, StringComparison.Ordinal);
        }

        Assert.Equal(0, dispatchCount);

        // Clean frame control still dispatches normally.
        using var clean = new DuplexStream(Encoding.UTF8.GetBytes(Envelope(IpcCommandTypes.Capabilities) + "\n"));
        using var cleanCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await dispatcher.HandleConnectionAsync(clean, new IpcCaller("S-1-5-21-test", CanWrite: true), cleanCts.Token);
        var ok = Assert.Single(Responses(clean));
        Assert.True(ok.Ok);
    }

    [Fact]
    public async Task Stalled_reader_response_write_times_out_and_releases_connection()
    {
        var dispatcher = NewDispatcher();
        var input = string.Join('\n', Enumerable.Repeat(Envelope(IpcCommandTypes.Capabilities), 100)) + "\n";
        using var stream = new BlockingWriteStream(Encoding.UTF8.GetBytes(input));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        var task = dispatcher.HandleConnectionAsync(stream, new IpcCaller("S-1-5-21-test", CanWrite: true), cts.Token);
        var completed = await Task.WhenAny(task, Task.Delay(IpcRequestDispatcher.WriteTimeout + TimeSpan.FromSeconds(3)));

        Assert.Same(task, completed);
        await task;
        Assert.True(stream.WriteAttempts > 0);
        Assert.True(stream.WriteCanceled);
    }

    [Fact]
    public async Task Hundred_concurrent_malformed_and_partial_frames_are_bounded()
    {
        var dispatcher = NewDispatcher();
        var oversized = new string('x', IpcProtocol.MaxMessageBytes + 64);
        var deep = new string('[', 12) + new string(']', 12);
        var validEnvelope = Envelope(IpcCommandTypes.Capabilities);

        var tasks = new List<Task<(string Kind, int Responses)>>();
        for (var i = 0; i < 100; i++)
        {
            var kind = (i % 5) switch
            {
                0 => "valid",
                1 => "invalid-json",
                2 => "oversized",
                3 => "deep",
                _ => "partial",
            };
            tasks.Add(Task.Run(async () =>
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(12));
                if (kind == "partial")
                {
                    using var partial = new PartialFrameStream(Encoding.UTF8.GetBytes("{\"type\":\"cap"));
                    await dispatcher.HandleConnectionAsync(partial, new IpcCaller("S-1-5-21-x", CanWrite: true), cts.Token);
                    return (kind, 0);
                }

                var line = kind switch
                {
                    "valid" => validEnvelope,
                    "invalid-json" => "not-json",
                    "oversized" => oversized,
                    _ => deep,
                };
                using var duplex = new DuplexStream(Encoding.UTF8.GetBytes(line + "\n"));
                await dispatcher.HandleConnectionAsync(duplex, new IpcCaller("S-1-5-21-x", CanWrite: true), cts.Token);
                return (kind, Responses(duplex).Count);
            }));
        }

        var results = await Task.WhenAll(tasks);
        Assert.Equal(20, results.Count(r => r.Kind == "valid" && r.Responses == 1));
        Assert.Equal(20, results.Count(r => r.Kind == "invalid-json" && r.Responses == 1));
        Assert.Equal(20, results.Count(r => r.Kind == "oversized" && r.Responses == 1));
        Assert.Equal(20, results.Count(r => r.Kind == "deep" && r.Responses == 1));
        Assert.Equal(20, results.Count(r => r.Kind == "partial" && r.Responses == 0));
    }

    private sealed class DuplexStream(byte[] input) : Stream
    {
        private int _position;
        private readonly MemoryStream _written = new();

        public byte[] Written => _written.ToArray();

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count)
        {
            var n = Math.Min(count, input.Length - _position);
            if (n <= 0) return 0;
            Buffer.BlockCopy(input, _position, buffer, offset, n);
            _position += n;
            return n;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var n = Math.Min(buffer.Length, input.Length - _position);
            if (n <= 0) return ValueTask.FromResult(0);
            input.AsSpan(_position, n).CopyTo(buffer.Span);
            _position += n;
            return ValueTask.FromResult(n);
        }

        public override void Write(byte[] buffer, int offset, int count) => _written.Write(buffer, offset, count);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            _written.Write(buffer.Span);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class BlockingWriteStream(byte[] input) : Stream
    {
        private int _position;
        private int _writeAttempts;
        private int _writesCanceled;

        public int WriteAttempts => Volatile.Read(ref _writeAttempts);
        public bool WriteCanceled => Volatile.Read(ref _writesCanceled) > 0;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count)
        {
            var n = Math.Min(count, input.Length - _position);
            if (n <= 0) return 0;
            Buffer.BlockCopy(input, _position, buffer, offset, n);
            _position += n;
            return n;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var n = Math.Min(buffer.Length, input.Length - _position);
            if (n <= 0) return ValueTask.FromResult(0);
            input.AsSpan(_position, n).CopyTo(buffer.Span);
            _position += n;
            return ValueTask.FromResult(n);
        }

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _writeAttempts);
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                Interlocked.Increment(ref _writesCanceled);
                throw;
            }
        }
    }

    private sealed class PartialFrameStream(byte[] firstChunk) : Stream
    {
        private int _sent;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) { }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_sent == 0)
            {
                _sent = 1;
                firstChunk.AsSpan().CopyTo(buffer.Span);
                return firstChunk.Length;
            }

            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
            return 0;
        }
    }
}
