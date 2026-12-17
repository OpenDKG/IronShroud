// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;

namespace Ironshroud.Presentation;

/// <summary>
/// Zero-CPU cross-platform Tamper Sentinel.
/// Marks a sentinel file as active on startup and marks it cleanly stopped on Dispose.
/// If the previous session terminated unexpectedly (e.g., killed by malware or forced crash),
/// the next startup detects the unclean exit and raises a TAMPER ALERT.
/// </summary>
public sealed class TamperSentinel
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    public TamperSentinel(string? localAppData = null)
    {
        var baseDir = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(baseDir))
        {
            baseDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                ".local",
                "share");
        }

        SentinelPath = Path.Combine(baseDir, "Ironshroud", "tamper-sentinel.json");
    }

    public string SentinelPath { get; }

    /// <summary>
    /// Marks the current process as running and returns true if the PREVIOUS session ended uncleanly.
    /// </summary>
    public bool MarkStartedAndCheckUncleanPrevious(out string? previousDetail)
    {
        previousDetail = null;
        var unclean = false;
        try
        {
            if (File.Exists(SentinelPath))
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(SentinelPath));
                var root = doc.RootElement;
                var wasRunning = root.TryGetProperty("running", out var r) && r.GetBoolean();
                var cleanStop = root.TryGetProperty("cleanStop", out var c) && c.GetBoolean();
                var prevPid = root.TryGetProperty("pid", out var p) ? p.GetInt32() : 0;
                var prevStarted = root.TryGetProperty("startedUtc", out var s) ? s.GetString() : null;
                if (wasRunning && !cleanStop && prevPid != Environment.ProcessId)
                {
                    unclean = true;
                    previousDetail = $"Previous Ironshroud session (PID {prevPid}, started {prevStarted ?? "unknown"}) terminated unexpectedly without clean shutdown.";
                }
            }
        }
        catch
        {
            // Ignore malformed sentinel.
        }

        WriteState(running: true, cleanStop: false);
        return unclean;
    }

    public void MarkCleanShutdown() => WriteState(running: false, cleanStop: true);

    private void WriteState(bool running, bool cleanStop)
    {
        try
        {
            var dir = Path.GetDirectoryName(SentinelPath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var json = JsonSerializer.Serialize(new
            {
                running,
                cleanStop,
                pid = Environment.ProcessId,
                startedUtc = DateTimeOffset.UtcNow.ToString("O"),
            }, JsonOptions);
            File.WriteAllText(SentinelPath, json + "\n", new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        catch
        {
            // Never crash startup/shutdown on sentinel I/O errors.
        }
    }
}
