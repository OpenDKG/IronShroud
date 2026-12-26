// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using System.Diagnostics;
using System.IO;

namespace LockTier.Setup;

/// <summary>
/// Closes running LockTier desktop instances before an update or uninstall. When Setup is launched
/// from the running desktop app's in-app updater, Setup is a child process of <c>LockTier.Desktop</c>,
/// so terminating only the target desktop process (<c>entireProcessTree: false</c>) avoids killing
/// Setup itself or failing with <see cref="AggregateException"/> / <see cref="Win32Exception"/> on
/// child processes. Falls back to <c>taskkill /F /PID</c> if <see cref="Process.Kill()"/> fails.
/// </summary>
internal static class SetupProcessCloser
{
    internal static readonly string[] DesktopProcessNames =
    [
        "LockTier.Desktop",
        "LockTier.Desktop.Avalonia.Windows",
        "Ironshroud.Desktop",
        "Axiom.Desktop",
        "Netpetra.Desktop",
    ];

    internal static void TerminateProcess(Process process)
    {
        ArgumentNullException.ThrowIfNull(process);
        if (HasExitedSafe(process))
        {
            return;
        }

        int pid;
        try
        {
            pid = process.Id;
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
        {
            return;
        }

        try
        {
            process.Kill(entireProcessTree: false);
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException or AggregateException)
        {
        }

        if (!WaitForExitSafe(process, 3000) && !HasExitedSafe(process))
        {
            TryTaskKill(pid);
            _ = WaitForExitSafe(process, 3000);
        }
    }

    internal static bool CloseDesktopProcesses(Action<string>? report, int gracefulWaitMs = 400)
    {
        var running = GetRunningDesktopProcesses();
        if (running.Length == 0)
        {
            return true;
        }

        report?.Invoke($"Closing {running.Length} running LockTier desktop process(es)...");
        TerminateAll(running, gracefulWaitMs);

        for (var attempt = 0; attempt < 20; attempt++)
        {
            var remaining = GetRunningDesktopProcesses();
            if (remaining.Length == 0)
            {
                return true;
            }

            // Retry force-termination if a stubborn or newly-started instance is still alive.
            if (attempt is 3 or 9)
            {
                TerminateAll(remaining, gracefulWaitMs: 0);
            }
            else
            {
                DisposeAll(remaining);
            }

            Thread.Sleep(250);
        }

        report?.Invoke("LockTier could not be closed automatically. Exit LockTier from its tray icon and run Setup again.");
        return false;
    }

    private static Process[] GetRunningDesktopProcesses()
    {
        var list = new List<Process>();
        foreach (var name in DesktopProcessNames)
        {
            foreach (var proc in Process.GetProcessesByName(name))
            {
                if (proc.Id == Environment.ProcessId || HasExitedSafe(proc))
                {
                    proc.Dispose();
                    continue;
                }

                list.Add(proc);
            }
        }

        return [.. list];
    }

    private static void TerminateAll(Process[] processes, int gracefulWaitMs)
    {
        try
        {
            foreach (var proc in processes)
            {
                try
                {
                    if (proc.Id == Environment.ProcessId || HasExitedSafe(proc))
                    {
                        continue;
                    }

                    // CloseMainWindow typically minimizes/hides to the tray when tray notifications
                    // are enabled; wait briefly, then terminate the desktop process explicitly.
                    if (gracefulWaitMs > 0)
                    {
                        _ = proc.CloseMainWindow();
                        if (WaitForExitSafe(proc, gracefulWaitMs))
                        {
                            continue;
                        }
                    }

                    TerminateProcess(proc);
                }
                catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException or AggregateException)
                {
                }
            }
        }
        finally
        {
            DisposeAll(processes);
        }
    }

    private static void TryTaskKill(int pid)
    {
        try
        {
            using var killer = Process.Start(new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "taskkill.exe"),
                Arguments = $"/F /PID {pid}",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            killer?.WaitForExit(4000);
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or IOException)
        {
        }
    }

    private static bool HasExitedSafe(Process process)
    {
        try
        {
            return process.HasExited;
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException)
        {
            return false;
        }
    }

    private static bool WaitForExitSafe(Process process, int timeoutMs)
    {
        try
        {
            return process.WaitForExit(timeoutMs);
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException)
        {
            return false;
        }
    }

    private static void DisposeAll(Process[] processes)
    {
        foreach (var proc in processes)
        {
            proc.Dispose();
        }
    }
}
