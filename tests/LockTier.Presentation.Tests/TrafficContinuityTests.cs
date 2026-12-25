// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class TrafficContinuityTests
{
    [Fact]
    public void Short_timer_jitter_and_transient_secondary_adapter_do_not_insert_nan_gaps()
    {
        using var engine = new TrafficEngine(new StubTimerFactory());
        engine.Start();
        engine.SeedCountersForTests(new Dictionary<string, (long Sent, long Received)>(StringComparer.Ordinal)
        {
            ["nic-primary"] = (1_000, 5_000),
            ["nic-secondary"] = (100, 200),
        });

        var t0 = DateTimeOffset.UtcNow;

        // 3.0s UI-thread jitter + secondary adapter disappears mid-tick: primary NIC bytes must still be measured continuously.
        engine.RecordCounterDelta(
            new Dictionary<string, (long Sent, long Received)>(StringComparer.Ordinal)
            {
                ["nic-primary"] = (4_000, 17_000),
            },
            elapsed: 3.0,
            nowTimestamp: t0);

        // Last 3 samples (2 filled intermediate seconds + current tick) should all be finite interval averages (1000 B/s up, 4000 B/s down).
        var tail = engine.Samples.TakeLast(3).ToArray();
        Assert.All(tail, sample =>
        {
            Assert.True(double.IsFinite(sample.Upload));
            Assert.True(double.IsFinite(sample.Download));
            Assert.Equal(1_000d, sample.Upload, precision: 2);
            Assert.Equal(4_000d, sample.Download, precision: 2);
        });
    }

    [Fact]
    public void Genuine_long_sleep_pause_still_records_nan_gap()
    {
        using var engine = new TrafficEngine(new StubTimerFactory());
        engine.Start();
        engine.SeedCountersForTests(new Dictionary<string, (long Sent, long Received)>(StringComparer.Ordinal)
        {
            ["nic-primary"] = (1_000, 5_000),
        });

        engine.RecordCounterDelta(
            new Dictionary<string, (long Sent, long Received)>(StringComparer.Ordinal)
            {
                ["nic-primary"] = (50_000, 150_000),
            },
            elapsed: 25.0,
            nowTimestamp: DateTimeOffset.UtcNow);

        Assert.True(double.IsNaN(engine.LatestUpload));
        Assert.True(double.IsNaN(engine.LatestDownload));
    }

    private sealed class StubTimerFactory : IUiTimerFactory
    {
        public IUiTimer Create(TimeSpan interval) => new StubTimer(interval);

        private sealed class StubTimer(TimeSpan interval) : IUiTimer
        {
            public TimeSpan Interval { get; set; } = interval;
            public bool IsEnabled { get; private set; }
            public event EventHandler? Tick { add { } remove { } }
            public void Start() => IsEnabled = true;
            public void StopTimer() => IsEnabled = false;
            public void Dispose() => StopTimer();
        }
    }
}
