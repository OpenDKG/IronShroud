// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Net.Sockets;
using System.Text;
using LockTier.Contracts.Blackbox;

namespace LockTier.Presentation;

/// <summary>
/// Local process and port helpers for the optional Blackbox and DKG modules. The supervisor uses
/// them to tell "still starting" from "down", and to avoid starting a second copy of a node that
/// already owns its port.
/// </summary>
public static class LocalModuleRuntime
{
    public const int BlackboxPort = 9700;

    /// <summary>Blackbox's bundled DKG node. The standalone LockTier node uses 9200.</summary>
    public const int BlackboxDkgPort = 9320;

    public const int StandaloneDkgPort = 9200;

    /// <summary>
    /// Asynchronous loopback TCP listener probe with bounded timeout — safe for UI callers
    /// without blocking the calling thread.
    /// </summary>
    public static async Task<bool> IsPortListeningAsync(
        int port,
        int timeoutMilliseconds = 500,
        CancellationToken cancellationToken = default)
    {
        if (port is <= 0 or > 65535 || timeoutMilliseconds < 0)
        {
            return false;
        }

        try
        {
            using var client = new TcpClient();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(timeoutMilliseconds);
            await client.ConnectAsync("127.0.0.1", port, cts.Token).ConfigureAwait(false);
            return client.Connected;
        }
        catch (Exception exception) when (exception is
                     SocketException or OperationCanceledException or ObjectDisposedException or InvalidOperationException)
        {
            return false;
        }
    }

    /// <summary>
    /// True when something is listening on the loopback port. This is deliberate: a listener that
    /// has not finished its HTTP handshake still must not be joined by a second process.
    /// </summary>
    public static bool IsPortListening(int port, int timeoutMilliseconds = 500)
    {
        try
        {
            using var client = new TcpClient();
            var task = client.ConnectAsync("127.0.0.1", port);
            if (!task.Wait(timeoutMilliseconds))
            {
                _ = task.ContinueWith(
                    static t => _ = t.Exception,
                    CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
                return false;
            }

            return client.Connected;
        }
        catch (Exception exception) when (exception is
                     SocketException or AggregateException or ObjectDisposedException or InvalidOperationException)
        {
            return false;
        }
    }

    public static bool AnyDkgPortListening =>
        IsBlackboxDkgPortListening || IsStandaloneDkgPortListening;

    /// <summary>
    /// True when something is listening on the given DKG API port. DKG lifecycle checks use this so
    /// that Blackbox's bundled node on 9320 is never mistaken for the standalone node on 9200 (or
    /// the reverse) when the configured target port differs from the default.
    /// </summary>
    public static bool IsDkgPortListening(int port, int timeoutMilliseconds = 500)
    {
        if (port is <= 0 or > 65535 || timeoutMilliseconds < 0)
        {
            return false;
        }

        return IsPortListening(port, timeoutMilliseconds);
    }

    /// <summary>
    /// True when the standalone DKG node's effective API port is accepting connections. The port is
    /// read from the effective DKG config so a configured non-default port is never mistaken for
    /// Blackbox's bundled node on 9320 (or the reverse).
    /// </summary>
    public static bool IsStandaloneDkgPortListening =>
        IsDkgPortListening(ResolveStandaloneDkgPort());

    private static int ResolveStandaloneDkgPort()
    {
        foreach (var home in StandaloneDkgHomeCandidates())
        {
            if (!Directory.Exists(home))
            {
                continue;
            }

            var apiPortFile = Path.Combine(home, "api.port");
            if (!File.Exists(apiPortFile))
            {
                continue;
            }

            try
            {
                var port = DkgHomeResolver.ReadApiPort(File.ReadAllText(apiPortFile));
                if (port is not null)
                {
                    return port.Value;
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }
        }

        return StandaloneDkgPort;
    }

    private static IEnumerable<string> StandaloneDkgHomeCandidates()
    {
        var configured = Environment.GetEnvironmentVariable("LOCKTIER_DKG_HOME");
        if (!string.IsNullOrWhiteSpace(configured))
        {
            yield return configured;
        }

        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrWhiteSpace(userProfile))
        {
            yield return Path.Combine(userProfile, ".dkg");
            yield return Path.Combine(userProfile, ".config", "locktier", "dkg");
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            yield return Path.Combine(localAppData, "LockTier", "dkg");
            yield return Path.Combine(localAppData, "locktier", "dkg");
        }
    }

    /// <summary>True when the Blackbox-bundled DKG node's default API port (9320) is accepting connections.</summary>
    public static bool IsBlackboxDkgPortListening => IsDkgPortListening(BlackboxDkgPort);

    internal static bool StopBlackboxDashboard(string launcher)
    {
        if (!OperatingSystem.IsWindows())
        {
            return StopProcesses([launcher, "start-dashboard.py"], log: null, timeoutSeconds: 10);
        }

        var escaped = launcher.Replace("'", "''", StringComparison.Ordinal);
        var script = $$"""
            $ErrorActionPreference = 'Stop'
            $launcher = '{{escaped}}'
            $python = @(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'")
            $owned = [System.Collections.Generic.HashSet[uint32]]::new()
            foreach ($process in $python) {
              if ($process.CommandLine -and
                  $process.CommandLine.IndexOf($launcher, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                [void]$owned.Add($process.ProcessId)
              }
            }
            if ($owned.Count -eq 0) { exit 1 }
            do {
              $oldCount = $owned.Count
              foreach ($process in $python) {
                if ($owned.Contains($process.ParentProcessId)) {
                  [void]$owned.Add($process.ProcessId)
                }
              }
            } while ($owned.Count -gt $oldCount)
            foreach ($idToStop in $owned) {
              Stop-Process -Id $idToStop -Force -ErrorAction SilentlyContinue
            }
            """;
        return RunHiddenPowerShell(script, log: null, TimeSpan.FromSeconds(10));
    }

    /// <summary>
    /// Waits for a module port, polling in short steps. Returns true as soon as the port accepts a
    /// connection; the HTTP contract is verified separately by <c>OptionalModuleProbe</c>.
    /// </summary>
    public static async Task<bool> WaitForPortAsync(
        int port,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (await IsPortListeningAsync(port, 500, cancellationToken).ConfigureAwait(false))
            {
                return true;
            }

            await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
        }

        return await IsPortListeningAsync(port, 500, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Stops module processes whose command line mentions one of the LockTier-owned paths or markers.
    /// Windows PowerShell 5.1 cannot call <c>String.Contains(string, StringComparison)</c>, so the
    /// script uses an ordinal <c>IndexOf</c>. Nothing outside the given markers is touched.
    /// </summary>
    public static bool StopProcesses(
        IEnumerable<string> markers,
        Action<string>? log = null,
        int timeoutSeconds = 30)
    {
        if (!OperatingSystem.IsWindows())
        {
            var unixMarkers = markers
                .Where(marker => !string.IsNullOrWhiteSpace(marker))
                .ToArray();
            if (unixMarkers.Length == 0)
            {
                return true;
            }

            var escapedMarkers = string.Join(" ", unixMarkers.Select(m => "'" + m.Replace("'", "'\\''", StringComparison.Ordinal) + "'"));
            var unixScript = $$"""
                pids=""
                for m in {{escapedMarkers}}; do
                  matched=$(ps -u "$(id -u)" -o pid=,args= 2>/dev/null | awk -v m="$m" -v self="$$" 'index(tolower($0), tolower(m)) > 0 && $1 != self {print $1}')
                  pids="$pids $matched"
                done
                uniq_pids=$(printf '%s\n' $pids | awk 'NF && !seen[$1]++')
                count=0
                for p in $uniq_pids; do
                  kill -TERM "$p" 2>/dev/null && count=$((count+1))
                done
                if [ -n "$uniq_pids" ]; then
                  sleep 1
                  for p in $uniq_pids; do
                    kill -0 "$p" 2>/dev/null && kill -KILL "$p" 2>/dev/null || true
                  done
                fi
                echo "stopped=$count"
                """;
            return RunHiddenShell(unixScript, log, TimeSpan.FromSeconds(timeoutSeconds));
        }

        var needles = markers
            .Where(marker => !string.IsNullOrWhiteSpace(marker))
            .Select(marker => "'" + marker.Replace("'", "''", StringComparison.Ordinal) + "'")
            .ToArray();
        if (needles.Length == 0)
        {
            return true;
        }

        var script = $$"""
            $ErrorActionPreference = 'Continue'
            $needles = @({{string.Join(", ", needles)}})
            $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
              Where-Object {
                $line = $_.CommandLine
                if (-not $line) { return $false }
                foreach ($needle in $needles) {
                  if ($line.IndexOf([string]$needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
                }
                return $false
              })
            foreach ($p in $procs) {
              Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
            }
            foreach ($p in $procs) {
              Wait-Process -Id $p.ProcessId -Timeout 5 -ErrorAction SilentlyContinue
            }
            Write-Output "stopped=$($procs.Count)"
            """;

        return RunHiddenPowerShell(script, log, TimeSpan.FromSeconds(timeoutSeconds));
    }

    /// <summary>Runs a short hidden process and mirrors its output to the caller's log.</summary>
    public static bool RunProcess(
        string fileName,
        string arguments,
        Action<string>? log,
        TimeSpan timeout)
    {
        var startInfo = new ProcessStartInfo(fileName, arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        OptionalModuleInstaller.ApplyEffectivePath(startInfo);

        try
        {
            using var process = Process.Start(startInfo);
            if (process is null)
            {
                log?.Invoke($"Could not start {Path.GetFileName(fileName)}.");
                return false;
            }

            using var deadline = new CancellationTokenSource(timeout);
            var output = process.StandardOutput.ReadToEndAsync(deadline.Token);
            var error = process.StandardError.ReadToEndAsync(deadline.Token);
            var completion = Task.WhenAll(output, error, process.WaitForExitAsync(deadline.Token));
            try
            {
                completion.WaitAsync(deadline.Token).GetAwaiter().GetResult();
            }
            catch (OperationCanceledException) when (deadline.IsCancellationRequested)
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch (Exception exception) when (exception is InvalidOperationException or System.ComponentModel.Win32Exception)
                {
                }

                // Wait briefly for the killed process's pipe reads and exit waiter to settle before
                // disposing the Process streams, and observe any fault so it never surfaces as an
                // UnobservedTaskException.
                try
                {
                    completion.WaitAsync(TimeSpan.FromSeconds(2)).GetAwaiter().GetResult();
                }
                catch (Exception exception) when (exception is OperationCanceledException or IOException or InvalidOperationException or TimeoutException)
                {
                }

                _ = completion.ContinueWith(
                    static task => _ = task.Exception,
                    CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);

                log?.Invoke($"{Path.GetFileName(fileName)} timed out.");
                return false;
            }

            foreach (var line in (output.GetAwaiter().GetResult() + "\n" + error.GetAwaiter().GetResult())
                         .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                         .TakeLast(12))
            {
                log?.Invoke(line);
            }

            return process.ExitCode == 0;
        }
        catch (Exception exception) when (exception is
                     System.ComponentModel.Win32Exception or InvalidOperationException or
                     IOException or UnauthorizedAccessException)
        {
            log?.Invoke($"{Path.GetFileName(fileName)} failed: {exception.Message}");
            return false;
        }
    }

    /// <summary>Runs a short hidden PowerShell script and mirrors its output to the caller's log.</summary>
    public static bool RunHiddenPowerShell(string script, Action<string>? log, TimeSpan timeout)
    {
        if (!OperatingSystem.IsWindows())
        {
            // The module scripts (process cleanup, uninstall) use Windows PowerShell and CIM.
            log?.Invoke(OptionalModuleInstaller.UnsupportedInstallMessage);
            return false;
        }

        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        return RunProcess(
            OptionalModuleInstaller.ResolvePowerShellExecutable(),
            $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}",
            log,
            timeout);
    }

    /// <summary>Runs a hidden POSIX shell script and mirrors its output to the caller's log.</summary>
    public static bool RunHiddenShell(string script, Action<string>? log, TimeSpan timeout)
    {
        var shell = File.Exists("/bin/bash") ? "/bin/bash" : "/bin/sh";
        var encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(script));
        var runner = $"eval \"$(printf '%s' '{encoded}' | base64 -d 2>/dev/null || printf '%s' '{encoded}' | base64 -D)\"";
        return RunProcess(shell, $"-c \"{runner.Replace("\"", "\\\"", StringComparison.Ordinal)}\"", log, timeout);
    }
}
