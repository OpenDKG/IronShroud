// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;

namespace LockTier.Presentation.Tests;

/// <summary>
/// Async line-oriented client stdin for in-process <c>RunStdioProxyAsync</c> tests:
/// lines can be enqueued at any time and <see cref="Complete"/> signals EOF.
/// </summary>
internal sealed class R112ALineReader : TextReader
{
    private readonly object _gate = new();
    private readonly Queue<string> _pending = new();
    private readonly SemaphoreSlim _signal = new(0);
    private string? _current;
    private int _offset;
    private bool _completed;

    public void Enqueue(string line)
    {
        lock (_gate)
        {
            _pending.Enqueue(line);
        }
        _signal.Release();
    }

    public void Complete()
    {
        lock (_gate)
        {
            _completed = true;
        }
        _signal.Release();
    }

    public override async ValueTask<int> ReadAsync(Memory<char> buffer, CancellationToken cancellationToken = default)
    {
        while (true)
        {
            lock (_gate)
            {
                if (_current is not null && _offset < _current.Length)
                {
                    var count = Math.Min(buffer.Length, _current.Length - _offset);
                    _current.AsSpan(_offset, count).CopyTo(buffer.Span);
                    _offset += count;
                    return count;
                }

                if (_pending.Count > 0)
                {
                    _current = _pending.Dequeue() + "\n";
                    _offset = 0;
                    continue;
                }

                if (_completed)
                {
                    return 0;
                }
            }

            await _signal.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public override int Read(char[] buffer, int index, int count) =>
        ReadAsync(buffer.AsMemory(index, count)).AsTask().GetAwaiter().GetResult();
}

/// <summary>
/// Captures stdout lines written by the proxy to the wrapped MCP client and lets tests
/// await a specific line deterministically.
/// </summary>
internal sealed class R112ALineWriter : TextWriter
{
    private readonly object _gate = new();
    private readonly List<string> _lines = new();
    private readonly List<(Func<string, bool> Predicate, TaskCompletionSource<string> Tcs)> _waiters = new();

    public override Encoding Encoding => Encoding.UTF8;

    public IReadOnlyList<string> Lines
    {
        get
        {
            lock (_gate)
            {
                return _lines.ToArray();
            }
        }
    }

    public Task<string> WaitForLineAsync(Func<string, bool> predicate, int timeoutMs = 15000)
    {
        TaskCompletionSource<string> tcs;
        lock (_gate)
        {
            foreach (var existing in _lines)
            {
                if (predicate(existing))
                {
                    return Task.FromResult(existing);
                }
            }

            tcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            _waiters.Add((predicate, tcs));
        }

        return tcs.Task.WaitAsync(TimeSpan.FromMilliseconds(timeoutMs));
    }

    private void AddLine(string line)
    {
        lock (_gate)
        {
            _lines.Add(line);
            for (var i = _waiters.Count - 1; i >= 0; i--)
            {
                if (_waiters[i].Predicate(line))
                {
                    var waiter = _waiters[i];
                    _waiters.RemoveAt(i);
                    waiter.Tcs.TrySetResult(line);
                }
            }
        }
    }

    public override void Write(char value)
    {
    }

    public override void Write(string? value)
    {
    }

    public override void WriteLine(string? value) => AddLine(value ?? string.Empty);

    public override Task WriteLineAsync(string? value)
    {
        AddLine(value ?? string.Empty);
        return Task.CompletedTask;
    }

    public override Task WriteLineAsync(ReadOnlyMemory<char> buffer, CancellationToken cancellationToken = default)
    {
        AddLine(buffer.ToString());
        return Task.CompletedTask;
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override void Flush()
    {
    }
}

internal static class R112AChildScripts
{
    public static string WriteScript(string directory, string name, string content)
    {
        var path = Path.Combine(directory, name);
        File.WriteAllText(path, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        return path;
    }

    public static string JsonRpc(string idJson, string body) =>
        $"{{\"jsonrpc\":\"2.0\",\"id\":{idJson},{body}}}";
}
