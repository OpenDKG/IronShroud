// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Text;

namespace Ironshroud.Core.Enforcement;

/// <summary>
/// Bounded, size-rotated file sink for the process-spawn audit. An unprivileged local user can
/// trigger a row on demand (any cmd.exe/powershell.exe/reg.exe start, or any executable from a
/// staging folder) and each new PID defeats de-duplication, so an unbounded append would let a
/// same-user process fill the system volume. Rows are written one JSON line at a time to
/// <c>path</c>; when the active file would exceed <c>maxBytes</c> it is rotated to
/// <c>path.1</c> ... <c>path.N</c> and only the newest <c>maxRetainedFiles</c> are kept.
/// </summary>
public sealed class RotatingProcessSpawnAuditSink : IProcessSpawnAuditSink, IDisposable
{
    public const long DefaultMaxBytes = 10L * 1024 * 1024;

    public const int DefaultMaxRetainedFiles = 1;

    public const long MinimumMaxBytes = 4 * 1024;

    private readonly Lock _sync = new();
    private readonly string _path;
    private readonly long _maxBytes;
    private readonly int _maxRetainedFiles;
    private StreamWriter? _writer;
    private long _writtenBytes;

    public RotatingProcessSpawnAuditSink(
        string path,
        long maxBytes = DefaultMaxBytes,
        int maxRetainedFiles = DefaultMaxRetainedFiles)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxBytes, MinimumMaxBytes);
        ArgumentOutOfRangeException.ThrowIfNegative(maxRetainedFiles);

        _path = Path.GetFullPath(path);
        _maxBytes = maxBytes;
        _maxRetainedFiles = maxRetainedFiles;
        var directory = Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        Open();
    }

    public string FilePath => _path;

    public void Record(ProcessSpawnAudit audit)
    {
        ArgumentNullException.ThrowIfNull(audit);

        var line = JsonLinesProcessSpawnSink.Serialize(audit);
        var lineBytes = Encoding.UTF8.GetByteCount(line) + Environment.NewLine.Length;
        lock (_sync)
        {
            if (_writer is null)
            {
                return;
            }

            if (_writtenBytes > 0 && _writtenBytes + lineBytes > _maxBytes)
            {
                Rotate();
            }

            _writer.WriteLine(line);
            _writer.Flush();
            _writtenBytes += lineBytes;
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            _writer?.Dispose();
            _writer = null;
        }
    }

    private void Rotate()
    {
        _writer?.Dispose();
        _writer = null;

        if (_maxRetainedFiles > 0)
        {
            var oldest = RotatedPath(_maxRetainedFiles);
            if (File.Exists(oldest))
            {
                File.Delete(oldest);
            }

            for (var index = _maxRetainedFiles - 1; index >= 1; index--)
            {
                var source = RotatedPath(index);
                if (File.Exists(source))
                {
                    File.Move(source, RotatedPath(index + 1), overwrite: true);
                }
            }

            if (File.Exists(_path))
            {
                File.Move(_path, RotatedPath(1), overwrite: true);
            }
        }
        else if (File.Exists(_path))
        {
            File.Delete(_path);
        }

        Open();
    }

    private void Open()
    {
        var stream = new FileStream(_path, FileMode.Append, FileAccess.Write, FileShare.Read);
        _writer = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false))
        {
            AutoFlush = false,
        };
        _writtenBytes = stream.Length;
    }

    private string RotatedPath(int index) =>
        _path + "." + index.ToString(CultureInfo.InvariantCulture);
}
