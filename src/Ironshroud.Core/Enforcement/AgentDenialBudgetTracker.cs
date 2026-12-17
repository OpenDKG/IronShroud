// SPDX-License-Identifier: GPL-3.0-or-later
namespace Ironshroud.Core.Enforcement;

/// <summary>Result of recording a blocked agent action against the per-session denial budget.</summary>
public sealed record DenialBudgetResult(
    string BucketKey,
    int CountInWindow,
    int Threshold,
    bool Tripped,
    bool NewlyTripped);

/// <summary>
/// Per-session denial-budget circuit breaker for AI agents.
/// Tracks blocked enforcement verdicts in a sliding time window; once an agent exceeds the
/// configured threshold (default: 5 blocks within 60 seconds), the breaker trips so Ironshroud can
/// automatically engage OS-level Agent Lockdown instead of letting a prompt-injected or looping
/// agent probe indefinitely for bypasses.
/// </summary>
public sealed class AgentDenialBudgetTracker
{
    public const int DefaultMaxDenials = 5;
    public static readonly TimeSpan DefaultWindow = TimeSpan.FromSeconds(60);

    private const int MaxTrackedBuckets = 256;

    private readonly int _threshold;
    private readonly TimeSpan _window;
    private readonly Lock _gate = new();
    private readonly Dictionary<string, BucketState> _buckets = new(StringComparer.OrdinalIgnoreCase);

    public AgentDenialBudgetTracker(int threshold = DefaultMaxDenials, TimeSpan? window = null)
    {
        if (threshold < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(threshold), "Denial budget threshold must be at least 1.");
        }

        _threshold = threshold;
        _window = window ?? DefaultWindow;
        if (_window <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(window), "Denial budget window must be positive.");
        }
    }

    public int Threshold => _threshold;

    public TimeSpan Window => _window;

    public DenialBudgetResult RecordBlock(string agentId, string? sessionId, DateTimeOffset utcNow)
    {
        var key = BuildKey(agentId, sessionId);
        lock (_gate)
        {
            PruneStaleBucketsLocked(utcNow);

            if (!_buckets.TryGetValue(key, out var state))
            {
                state = new BucketState();
                _buckets[key] = state;
            }

            PruneWindow(state, utcNow);
            state.Timestamps.Enqueue(utcNow);
            state.LastSeenUtc = utcNow;

            var count = state.Timestamps.Count;
            var tripped = count >= _threshold;
            var newlyTripped = tripped && !state.TrippedInCurrentWindow;
            if (newlyTripped)
            {
                state.TrippedInCurrentWindow = true;
            }

            return new DenialBudgetResult(key, count, _threshold, tripped, newlyTripped);
        }
    }

    public void Reset(string agentId, string? sessionId)
    {
        var key = BuildKey(agentId, sessionId);
        lock (_gate)
        {
            _buckets.Remove(key);
        }
    }

    private void PruneWindow(BucketState state, DateTimeOffset utcNow)
    {
        var cutoff = utcNow - _window;
        while (state.Timestamps.Count > 0 && state.Timestamps.Peek() < cutoff)
        {
            state.Timestamps.Dequeue();
        }

        if (state.Timestamps.Count < _threshold)
        {
            state.TrippedInCurrentWindow = false;
        }
    }

    private void PruneStaleBucketsLocked(DateTimeOffset utcNow)
    {
        if (_buckets.Count < MaxTrackedBuckets)
        {
            return;
        }

        var cutoff = utcNow - _window;
        var staleKeys = new List<string>();
        foreach (var pair in _buckets)
        {
            if (pair.Value.LastSeenUtc < cutoff)
            {
                staleKeys.Add(pair.Key);
            }
        }

        foreach (var key in staleKeys)
        {
            _buckets.Remove(key);
        }
    }

    private static string BuildKey(string agentId, string? sessionId)
    {
        var agent = string.IsNullOrWhiteSpace(agentId) ? "unknown" : agentId.Trim();
        var session = string.IsNullOrWhiteSpace(sessionId) ? "default" : sessionId.Trim();
        return $"{agent}::{session}";
    }

    private sealed class BucketState
    {
        public Queue<DateTimeOffset> Timestamps { get; } = new();
        public DateTimeOffset LastSeenUtc { get; set; }
        public bool TrippedInCurrentWindow { get; set; }
    }
}
