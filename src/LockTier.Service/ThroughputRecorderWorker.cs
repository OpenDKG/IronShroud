// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Net.NetworkInformation;
using LockTier.Persistence;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace LockTier.Service;

/// <summary>
/// Records system-wide interface throughput as one row per minute so the Overview page can show
/// 1h to 30d history instead of only the live five minutes. It reads the same interface counters
/// the desktop plots live and stores byte totals only - no payload, host or DNS content.
/// </summary>
public sealed partial class ThroughputRecorderWorker(
    HistoryStore store,
    ILogger<ThroughputRecorderWorker> logger) : BackgroundService
{
    private static readonly TimeSpan SampleInterval = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan FlushInterval = TimeSpan.FromMinutes(5);
    private const int MaxPendingBuckets = 1440;

    private readonly List<ThroughputBucket> _pendingBuckets = [];

    private readonly Dictionary<string, (long Sent, long Received)> _previous =
        new(StringComparer.Ordinal);

    private long _lastTimestamp;
    private long _adapterCacheTimestamp;
    private HashSet<string> _cachedPreferredAdapterIds = new(StringComparer.Ordinal);
    private DateTimeOffset _bucketStart;
    private long _uploadBytes;
    private long _downloadBytes;
    private double _measuredSeconds;
    private DateTimeOffset _lastFlush;

    private const double MinSampleElapsedSeconds = 0.25;
    private const double MaxSampleElapsedSeconds = 15.0;
    private static readonly TimeSpan AdapterCacheTtl = TimeSpan.FromSeconds(30);

    [LoggerMessage(EventId = 5001, Level = LogLevel.Debug, Message = "Throughput recorder started")]
    private static partial void LogStarted(ILogger logger);

    [LoggerMessage(EventId = 5002, Level = LogLevel.Warning, Message = "Throughput bucket write failed")]
    private static partial void LogWriteFailure(ILogger logger, Exception exception);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _bucketStart = FloorToMinute(DateTimeOffset.UtcNow);
        _previous.Clear();
        foreach (var (id, counters) in ReadCounters())
        {
            _previous[id] = counters;
        }

        _lastTimestamp = Stopwatch.GetTimestamp();
        _lastFlush = DateTimeOffset.UtcNow;
        LogStarted(logger);

        using var timer = new PeriodicTimer(SampleInterval);

        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                var now = DateTimeOffset.UtcNow;
                Accumulate(ReadCounters());

                if (now >= _bucketStart.AddMinutes(1))
                {
                    // Keep completed minutes in memory and write them in one batch later.
                    if (_measuredSeconds > 0)
                    {
                        _pendingBuckets.Add(new ThroughputBucket(
                            _bucketStart,
                            _uploadBytes,
                            _downloadBytes,
                            _measuredSeconds));
                        while (_pendingBuckets.Count > MaxPendingBuckets)
                        {
                            _pendingBuckets.RemoveAt(0);
                        }
                    }

                    _bucketStart = FloorToMinute(now);
                    _uploadBytes = 0;
                    _downloadBytes = 0;
                    _measuredSeconds = 0;

                    if (_pendingBuckets.Count >= 12 || now - _lastFlush >= FlushInterval)
                    {
                        await FlushAsync(stoppingToken).ConfigureAwait(false);
                    }

                    continue;
                }

                if (now - _lastFlush >= FlushInterval)
                {
                    await FlushAsync(stoppingToken).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }

        // Best effort on shutdown; the host is already stopping.
        await FlushAsync(CancellationToken.None).ConfigureAwait(false);
    }

    private void Accumulate(Dictionary<string, (long Sent, long Received)> current)
    {
        var timestamp = Stopwatch.GetTimestamp();
        var elapsed = (timestamp - _lastTimestamp) / (double)Stopwatch.Frequency;
        _lastTimestamp = timestamp;

        if (elapsed < MinSampleElapsedSeconds || elapsed > MaxSampleElapsedSeconds)
        {
            // A sub-tick glitch or long suspend/sleep pause is not a continuous sample. Resynchronise.
            ReplacePrevious(current);
            return;
        }

        long sent = 0;
        long received = 0;
        var matched = 0;
        foreach (var (id, counters) in current)
        {
            if (!_previous.TryGetValue(id, out var prior) ||
                counters.Sent < prior.Sent ||
                counters.Received < prior.Received)
            {
                continue;
            }

            sent += counters.Sent - prior.Sent;
            received += counters.Received - prior.Received;
            matched++;
        }

        ReplacePrevious(current);
        if (matched == 0)
        {
            return;
        }

        _uploadBytes += sent;
        _downloadBytes += received;
        _measuredSeconds += elapsed;
    }

    private async Task FlushAsync(CancellationToken cancellationToken)
    {
        _lastFlush = DateTimeOffset.UtcNow;

        var buckets = new List<ThroughputBucket>(_pendingBuckets);
        if (_measuredSeconds > 0)
        {
            buckets.Add(new ThroughputBucket(_bucketStart, _uploadBytes, _downloadBytes, _measuredSeconds));
        }

        if (buckets.Count == 0)
        {
            return;
        }

        try
        {
            await store.RecordThroughputBatchAsync(buckets, cancellationToken).ConfigureAwait(false);
            _pendingBuckets.Clear();
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            LogWriteFailure(logger, exception);
        }
    }

    private void ReplacePrevious(Dictionary<string, (long Sent, long Received)> current)
    {
        _previous.Clear();
        foreach (var (id, counters) in current)
        {
            _previous[id] = counters;
        }
    }

    private static DateTimeOffset FloorToMinute(DateTimeOffset value) =>
        new(value.Year, value.Month, value.Day, value.Hour, value.Minute, 0, TimeSpan.Zero);

    private Dictionary<string, (long Sent, long Received)> ReadCounters()
    {
        var routedPhysical = new Dictionary<string, (long, long)>(StringComparer.Ordinal);
        var physical = new Dictionary<string, (long, long)>(StringComparer.Ordinal);
        var fallback = new Dictionary<string, (long, long)>(StringComparer.Ordinal);
        var now = Stopwatch.GetTimestamp();
        var cacheValid = _adapterCacheTimestamp != 0 &&
                         _cachedPreferredAdapterIds.Count > 0 &&
                         Stopwatch.GetElapsedTime(_adapterCacheTimestamp, now) < AdapterCacheTtl;
        try
        {
            var adapters = NetworkInterface.GetAllNetworkInterfaces();
            if (cacheValid)
            {
                foreach (var adapter in adapters)
                {
                    if (!_cachedPreferredAdapterIds.Contains(adapter.Id) ||
                        adapter.OperationalStatus != OperationalStatus.Up)
                    {
                        continue;
                    }

                    try
                    {
                        var stats = adapter.GetIPStatistics();
                        routedPhysical[adapter.Id] = (stats.BytesSent, stats.BytesReceived);
                    }
                    catch (NetworkInformationException)
                    {
                    }
                }

                if (routedPhysical.Count > 0)
                {
                    return routedPhysical;
                }
            }

            foreach (var adapter in adapters)
            {
                if (adapter.OperationalStatus != OperationalStatus.Up ||
                    adapter.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                {
                    continue;
                }

                try
                {
                    var stats = adapter.GetIPStatistics();
                    var entry = (stats.BytesSent, stats.BytesReceived);
                    fallback[adapter.Id] = entry;
                    if (!IsVirtualOrOverlayAdapter(adapter))
                    {
                        physical[adapter.Id] = entry;
                        if (HasDefaultGateway(adapter))
                        {
                            routedPhysical[adapter.Id] = entry;
                        }
                    }
                }
                catch (NetworkInformationException)
                {
                    // An adapter can disappear mid-read; continue with remaining adapters.
                }
            }
        }
        catch (NetworkInformationException)
        {
            return routedPhysical.Count > 0 ? routedPhysical : physical;
        }

        var chosen = routedPhysical.Count > 0
            ? routedPhysical
            : physical.Count > 0 ? physical : fallback;
        if (chosen.Count > 0)
        {
            _cachedPreferredAdapterIds = new HashSet<string>(chosen.Keys, StringComparer.Ordinal);
            _adapterCacheTimestamp = now;
        }

        return chosen;
    }

    private static bool HasDefaultGateway(NetworkInterface adapter)
    {
        try
        {
            return adapter.GetIPProperties().GatewayAddresses.Count > 0;
        }
        catch
        {
            return false;
        }
    }

    private static bool IsVirtualOrOverlayAdapter(NetworkInterface adapter)
    {
        var text = $"{adapter.Name} {adapter.Description}";
        return text.Contains("WAN Miniport", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Miniport", StringComparison.OrdinalIgnoreCase)
            || text.Contains("vEthernet", StringComparison.OrdinalIgnoreCase)
            || text.Contains("vSwitch", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Virtual", StringComparison.OrdinalIgnoreCase)
            || text.Contains("VMware", StringComparison.OrdinalIgnoreCase)
            || text.Contains("WSL", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Wintun", StringComparison.OrdinalIgnoreCase)
            || text.Contains("WireGuard", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Tailscale", StringComparison.OrdinalIgnoreCase)
            || text.Contains("TAP-Windows", StringComparison.OrdinalIgnoreCase)
            || text.Contains("OpenVPN", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Proton", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Mullvad", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Npcap", StringComparison.OrdinalIgnoreCase)
            || text.Contains("ZeroTier", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Bluetooth", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Filter", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Scheduler", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Pseudo", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Teredo", StringComparison.OrdinalIgnoreCase)
            || text.Contains("isatap", StringComparison.OrdinalIgnoreCase)
            || text.Contains("Kernel Debug", StringComparison.OrdinalIgnoreCase);
    }
}
