// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;
using Ironshroud.Core.Enforcement;
using Ironshroud.Infrastructure.Windows.ProcessIdentity;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Ironshroud.Service;

/// <summary>
/// F-19 part B host: subscribes to Windows process-start events for the service lifetime, applies
/// the spawn policy/de-duplication and appends Record/Block rows to
/// <c>process-spawn-audit.jsonl</c> (under <c>%ProgramData%\Ironshroud</c> when running non-interactively
/// as a service, or <c>%LOCALAPPDATA%\Ironshroud</c> interactively). A failure to start the WMI feed is
/// logged and never stops the service.
/// </summary>
public sealed partial class ProcessSpawnAuditWorker : BackgroundService
{
    private readonly ILogger<ProcessSpawnAuditWorker> _logger;
    private readonly string _auditPath;

    public ProcessSpawnAuditWorker(ILogger<ProcessSpawnAuditWorker> logger)
        : this(logger, PrivacyShieldPaths.Resolve("process-spawn-audit.jsonl"))
    {
    }

    internal ProcessSpawnAuditWorker(ILogger<ProcessSpawnAuditWorker> logger, string auditPath)
    {
        _logger = logger;
        _auditPath = auditPath;
    }

    public string AuditPath => _auditPath;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        ProcessSpawnAuditRuntime? runtime = null;
        StreamWriter? writer = null;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_auditPath) ?? ".");
            writer = new StreamWriter(
                new FileStream(_auditPath, FileMode.Append, FileAccess.Write, FileShare.Read),
                new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false))
            {
                AutoFlush = true,
            };

            var handler = new ProcessSpawnAuditHandler(
                new AgentProcessSpawnMonitor(),
                new JsonLinesProcessSpawnSink(writer));
            runtime = new ProcessSpawnAuditRuntime(
                new WmiProcessStartSource(ResolveImagePath),
                handler);
            runtime.Start();
            LogStarted(_auditPath);
        }
        catch (Exception exception) when (
            exception is ManagementException or IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            runtime?.Dispose();
            runtime = null;
            if (writer is not null)
            {
                await writer.DisposeAsync().ConfigureAwait(false);
                writer = null;
            }

            LogStartFailed(exception);
        }

        try
        {
            await Task.Delay(Timeout.Infinite, stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            runtime?.Dispose();
            if (writer is not null)
            {
                await writer.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Process-spawn audit started; rows are appended to {Path}.")]
    private partial void LogStarted(string path);

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Process-spawn audit could not start; the service continues without it.")]
    private partial void LogStartFailed(Exception exception);

    private static string? ResolveImagePath(int processId)
    {
        if (processId <= 4)
        {
            return null;
        }

        // Direct Win32 QueryFullProcessImageNameW avoids per-process WMI ManagementObjectSearcher
        // allocations that otherwise bloat Service CPU and native COM heap over multi-hour runs.
        const uint ProcessQueryLimitedInformation = 0x1000;
        var handle = OpenProcessNative(ProcessQueryLimitedInformation, false, processId);
        if (handle == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            var buffer = new char[1024];
            var capacity = buffer.Length;
            if (QueryFullProcessImageNameNative(handle, 0, buffer, ref capacity) && capacity > 0)
            {
                return new string(buffer, 0, capacity);
            }
        }
        finally
        {
            CloseHandleNative(handle);
        }

        return null;
    }

    [DllImport("kernel32.dll", EntryPoint = "OpenProcess", SetLastError = true)]
    private static extern IntPtr OpenProcessNative(uint desiredAccess, bool inheritHandle, int processId);

    [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameNative(
        IntPtr processHandle,
        int flags,
        [Out] char[] exeName,
        ref int size);

    [DllImport("kernel32.dll", EntryPoint = "CloseHandle", SetLastError = true)]
    private static extern bool CloseHandleNative(IntPtr handle);
}
