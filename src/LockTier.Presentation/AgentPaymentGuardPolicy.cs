// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;

namespace LockTier.Presentation;

/// <summary>
/// Local-first, zero-telemetry configuration for the Non-Custodial Agent Payment &amp; x402 Guard.
/// Strictly inspection, blocking, and velocity circuit-breaking — NEVER stores wallet private keys
/// or performs transaction signing.
/// </summary>
public sealed record AgentPaymentGuardPolicy
{
    public const int CurrentSchemaVersion = 1;

    public int SchemaVersion { get; init; } = CurrentSchemaVersion;

    public bool Enabled { get; init; } = true;

    /// <summary>"enforce" (fail-closed block) or "audit" (log only).</summary>
    public string Mode { get; init; } = "enforce";

    public decimal MaxPerTxUsd { get; init; } = 0.10m;

    public decimal MaxPerHourUsd { get; init; } = 2.00m;

    public decimal MaxPerDayUsd { get; init; } = 10.00m;

    /// <summary>Maximum spend cap permitted for a single Stripe MPP / Tempo payment session.</summary>
    public decimal MaxSessionUsd { get; init; } = 2.00m;

    /// <summary>Maximum escrow budget permitted for a single ERC-8183 agentic commerce Job.</summary>
    public decimal MaxEscrowJobUsd { get; init; } = 5.00m;

    public int MaxTxPerMinute { get; init; } = 15;

    public int Max402ChallengesPerMinute { get; init; } = 20;

    public bool BlockUnlimitedApprovals { get; init; } = true;

    public bool BlockBlindSigning { get; init; } = true;

    public bool BlockMulticallWrapping { get; init; } = true;

    /// <summary>
    /// Rejects ERC-8183 escrow jobs whose evaluator is missing/zero-address/self-evaluating
    /// or whose custom hook contract is not explicitly allowlisted.
    /// </summary>
    public bool BlockUntrustedEscrowEvaluators { get; init; } = true;

    public bool UseLockTierGuardBloom { get; init; } = true;

    /// <summary>
    /// Optional explicit destination address allowlist (normalized lowercase EVM 0x... or Solana base58).
    /// When empty, any non-blocklisted address within spend caps is permitted.
    /// </summary>
    public IReadOnlyList<string> AllowlistAddresses { get; init; } = [];

    /// <summary>
    /// Optional explicit ERC-8183 trusted evaluator address allowlist.
    /// When non-empty, ERC-8183 escrow jobs must use an evaluator from this list.
    /// </summary>
    public IReadOnlyList<string> AllowlistEvaluators { get; init; } = [];

    /// <summary>
    /// Optional explicit x402/L402 merchant domain allowlist.
    /// When empty, any non-blocklisted domain within spend caps is permitted.
    /// </summary>
    public IReadOnlyList<string> AllowlistDomains { get; init; } = [];

    /// <summary>
    /// Offline per-transaction token-unit caps for volatile native assets (zero telemetry, no price oracle).
    /// </summary>
    public IReadOnlyDictionary<string, decimal> VolatileAssetPerTxCaps { get; init; } =
        new Dictionary<string, decimal>(StringComparer.OrdinalIgnoreCase)
        {
            ["ETH"] = 0.005m,
            ["WETH"] = 0.005m,
            ["SOL"] = 0.05m,
            ["WSOL"] = 0.05m,
            ["MATIC"] = 10.0m,
            ["POL"] = 10.0m,
            ["BTC"] = 0.0002m,
            ["SATS"] = 20000m,
        };

    public bool IsEnforceMode => !string.Equals(Mode, "audit", StringComparison.OrdinalIgnoreCase);

    public string FormatSummary() =>
        Enabled
            ? $"{(IsEnforceMode ? "Enforce" : "Audit")} · ${MaxPerTxUsd.ToString("0.00", CultureInfo.InvariantCulture)}/tx · ${MaxPerHourUsd.ToString("0.00", CultureInfo.InvariantCulture)}/hr · ${MaxPerDayUsd.ToString("0.00", CultureInfo.InvariantCulture)}/day · {MaxTxPerMinute} tx/min"
            : "Disabled";
}

/// <summary>
/// Persists <see cref="AgentPaymentGuardPolicy"/> atomically in local user config.
/// Fail-closed: if a policy file exists on disk but is corrupted/unreadable, <see cref="TryLoad"/>
/// returns <c>false</c> rather than silently falling back to permissive defaults.
/// </summary>
public sealed class AgentPaymentGuardPolicyStore
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
    };

    private readonly object _sync = new();
    private readonly string _path;

    public AgentPaymentGuardPolicyStore(string? path = null)
    {
        _path = string.IsNullOrWhiteSpace(path) ? DefaultPath : Path.GetFullPath(path);
    }

    public string FilePath => _path;

    public static string DefaultPath
    {
        get
        {
            if (OperatingSystem.IsWindows())
            {
                var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                return Path.Combine(localApp, "LockTier", "payment-guard.json");
            }

            var xdg = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME");
            if (!string.IsNullOrWhiteSpace(xdg))
            {
                return Path.Combine(xdg, "locktier", "payment-guard.json");
            }

            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            return Path.Combine(home, ".config", "locktier", "payment-guard.json");
        }
    }

    public bool TryLoad(out AgentPaymentGuardPolicy policy, out string? error)
    {
        lock (_sync)
        {
            error = null;
            if (!File.Exists(_path))
            {
                policy = new AgentPaymentGuardPolicy();
                return true;
            }

            try
            {
                var raw = File.ReadAllText(_path, Encoding.UTF8);
                var parsed = JsonSerializer.Deserialize<AgentPaymentGuardPolicy>(raw, JsonOptions);
                if (parsed is null)
                {
                    policy = new AgentPaymentGuardPolicy();
                    error = $"Payment guard policy file '{_path}' deserialized to null.";
                    return false;
                }

                if (parsed.MaxPerTxUsd < 0m || parsed.MaxPerHourUsd < 0m || parsed.MaxPerDayUsd < 0m ||
                    parsed.MaxSessionUsd < 0m || parsed.MaxEscrowJobUsd < 0m ||
                    parsed.MaxTxPerMinute < 0 || parsed.Max402ChallengesPerMinute < 0)
                {
                    policy = new AgentPaymentGuardPolicy();
                    error = $"Payment guard policy file '{_path}' contains negative limit values.";
                    return false;
                }

                policy = parsed with
                {
                    Mode = string.Equals(parsed.Mode, "audit", StringComparison.OrdinalIgnoreCase) ? "audit" : "enforce",
                    AllowlistAddresses = parsed.AllowlistAddresses ?? [],
                    AllowlistEvaluators = parsed.AllowlistEvaluators ?? [],
                    AllowlistDomains = parsed.AllowlistDomains ?? [],
                    VolatileAssetPerTxCaps = parsed.VolatileAssetPerTxCaps ?? new AgentPaymentGuardPolicy().VolatileAssetPerTxCaps,
                };
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                policy = new AgentPaymentGuardPolicy();
                error = $"Payment guard policy file '{_path}' is corrupted or unreadable: {ex.Message}";
                return false;
            }
        }
    }

    public AgentPaymentGuardPolicy LoadOrDefault() =>
        TryLoad(out var policy, out _) ? policy : new AgentPaymentGuardPolicy();

    public bool Save(AgentPaymentGuardPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        lock (_sync)
        {
            try
            {
                var dir = Path.GetDirectoryName(_path);
                if (!string.IsNullOrEmpty(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                var json = JsonSerializer.Serialize(policy with { SchemaVersion = AgentPaymentGuardPolicy.CurrentSchemaVersion }, JsonOptions);
                var temp = _path + "." + Path.GetRandomFileName() + ".tmp";
                try
                {
                    File.WriteAllText(temp, json, Encoding.UTF8);
                    if (!OperatingSystem.IsWindows())
                    {
                        try
                        {
                            File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                        }
                        catch
                        {
                            // Best-effort 0600 on Unix.
                        }
                    }

                    File.Move(temp, _path, overwrite: true);
                }
                finally
                {
                    if (File.Exists(temp))
                    {
                        File.Delete(temp);
                    }
                }

                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }
    }
}

public sealed record PaymentLedgerEntry(
    long TimestampUnixMs,
    decimal UsdAmount,
    string Scope,
    string Target);

public sealed record Challenge402Entry(
    long TimestampUnixMs,
    string Domain);

public sealed record PaymentLedgerSnapshot
{
    public int SchemaVersion { get; init; } = 1;
    public List<PaymentLedgerEntry> Payments { get; init; } = [];
    public List<Challenge402Entry> Challenges402 { get; init; } = [];
}

/// <summary>
/// Persisted, atomic, fail-closed rolling spend &amp; velocity circuit breaker.
/// Survives CLI/Gateway/mcp-wrap process restarts so an agent cannot reset hourly/daily caps
/// by restarting a subprocess.
/// </summary>
public sealed class PaymentSpendLedger
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);
    private const long OneMinuteMs = 60_000L;
    private const long OneHourMs = 3_600_000L;
    private const long OneDayMs = 86_400_000L;
    private const int MaxRetainedEntries = 4096;

    private static readonly ConcurrentDictionary<string, object> ProcessPathLocks = new(StringComparer.Ordinal);
    private readonly string _path;
    private readonly Func<DateTimeOffset> _clock;

    public PaymentSpendLedger(string? stateDirectory = null, Func<DateTimeOffset>? clock = null)
    {
        var dir = string.IsNullOrWhiteSpace(stateDirectory)
            ? GetDefaultStateDirectory()
            : Path.GetFullPath(stateDirectory);
        _path = Path.Combine(Path.GetFullPath(dir), "payment-spend-ledger.json");
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public string LedgerPath => _path;

    private object GetProcessLock() => ProcessPathLocks.GetOrAdd(_path, static _ => new object());

    public static string GetDefaultStateDirectory()
    {
        var policyDir = Path.GetDirectoryName(AgentPaymentGuardPolicyStore.DefaultPath);
        return string.IsNullOrWhiteSpace(policyDir) ? McpStdioWrapperGuard.GetDefaultStateDirectory() : policyDir;
    }

    /// <summary>
    /// Atomically evaluates spend/velocity caps AND records the payment if allowed.
    /// Prevents concurrent race conditions (two simultaneous requests both passing the cap check).
    /// </summary>
    public bool TryCheckAndRecordPayment(
        AgentPaymentGuardPolicy policy,
        decimal usdAmount,
        string scope,
        string target,
        out string ruleId,
        out string reason)
    {
        lock (GetProcessLock())
        {
            if (!TryAcquireCrossProcessLock(out var crossProcessLock, out var lockError))
            {
                ruleId = "LT-PAY-LEDGER-BUSY";
                reason = $"Payment spend ledger is locked by another process ({lockError}); blocking payment fail-closed.";
                return false;
            }

            try
            {
            if (usdAmount < 0m)
            {
                ruleId = "LT-PAY-INVALID-AMOUNT";
                reason = "Rejected negative payment amount (fail-closed).";
                return false;
            }

            if (usdAmount > policy.MaxPerTxUsd)
            {
                ruleId = "LT-PAY-CAP-PER-TX";
                reason = $"Payment of ${usdAmount.ToString("0.######", CultureInfo.InvariantCulture)} exceeds per-transaction cap of ${policy.MaxPerTxUsd.ToString("0.######", CultureInfo.InvariantCulture)}.";
                return false;
            }

            if (!TryLoadUnlocked(out var snapshot, out var loadError))
            {
                ruleId = "LT-PAY-LEDGER-CORRUPT";
                reason = $"Payment spend ledger is corrupted or unreadable ({loadError}); blocking payment fail-closed.";
                return false;
            }

            var nowMs = _clock().ToUnixTimeMilliseconds();
            PruneOldEntries(snapshot, nowMs);

            var minuteCount = 0;
            var hourTotal = 0m;
            var dayTotal = 0m;

            foreach (var entry in snapshot.Payments)
            {
                var age = nowMs - entry.TimestampUnixMs;
                if (age < 0) age = 0;
                if (age <= OneMinuteMs) minuteCount++;
                if (age <= OneHourMs) hourTotal += entry.UsdAmount;
                if (age <= OneDayMs) dayTotal += entry.UsdAmount;
            }

            if (minuteCount + 1 > policy.MaxTxPerMinute)
            {
                ruleId = "LT-PAY-VELOCITY-PER-MIN";
                reason = $"Agent payment velocity limit tripped ({minuteCount}/{policy.MaxTxPerMinute} tx in last 60s).";
                return false;
            }

            if (hourTotal + usdAmount > policy.MaxPerHourUsd)
            {
                ruleId = "LT-PAY-CAP-PER-HOUR";
                reason = $"Payment of ${usdAmount.ToString("0.######", CultureInfo.InvariantCulture)} would bring 1h spend to ${(hourTotal + usdAmount).ToString("0.######", CultureInfo.InvariantCulture)} (cap: ${policy.MaxPerHourUsd.ToString("0.######", CultureInfo.InvariantCulture)}).";
                return false;
            }

            if (dayTotal + usdAmount > policy.MaxPerDayUsd)
            {
                ruleId = "LT-PAY-CAP-PER-DAY";
                reason = $"Payment of ${usdAmount.ToString("0.######", CultureInfo.InvariantCulture)} would bring 24h spend to ${(dayTotal + usdAmount).ToString("0.######", CultureInfo.InvariantCulture)} (cap: ${policy.MaxPerDayUsd.ToString("0.######", CultureInfo.InvariantCulture)}).";
                return false;
            }

            snapshot.Payments.Add(new PaymentLedgerEntry(nowMs, usdAmount, scope, target));
            // Retain the full rolling 24h payment history (age-pruned above) so high-volume
            // zero-value calls can never evict older spend from the hourly/daily cap totals.

            if (!TrySaveUnlocked(snapshot, out var saveError))
            {
                ruleId = "LT-PAY-LEDGER-IO";
                reason = $"Unable to persist payment spend ledger ({saveError}); blocking payment fail-closed.";
                return false;
            }

            ruleId = "ALLOW";
            reason = "Within non-custodial spend and velocity caps.";
            return true;
            }
            finally
            {
                crossProcessLock?.Dispose();
            }
        }
    }

    /// <summary>
    /// Tracks inbound HTTP 402 Payment Required responses to break infinite retry/drain loops.
    /// </summary>
    public bool TryCheckAndRecord402Challenge(
        AgentPaymentGuardPolicy policy,
        string domain,
        out string ruleId,
        out string reason)
    {
        lock (GetProcessLock())
        {
            if (!TryAcquireCrossProcessLock(out var crossProcessLock, out var lockError))
            {
                ruleId = "LT-PAY-LEDGER-BUSY";
                reason = $"Payment spend ledger is locked by another process ({lockError}); blocking HTTP 402 flow fail-closed.";
                return false;
            }

            try
            {
            if (!TryLoadUnlocked(out var snapshot, out var loadError))
            {
                ruleId = "LT-PAY-LEDGER-CORRUPT";
                reason = $"Payment spend ledger is corrupted or unreadable ({loadError}); blocking HTTP 402 flow fail-closed.";
                return false;
            }

            var nowMs = _clock().ToUnixTimeMilliseconds();
            PruneOldEntries(snapshot, nowMs);

            var recentTotal = 0;
            foreach (var c in snapshot.Challenges402)
            {
                var age = nowMs - c.TimestampUnixMs;
                if (age >= 0 && age <= OneMinuteMs)
                {
                    recentTotal++;
                }
            }

            if (recentTotal + 1 > policy.Max402ChallengesPerMinute)
            {
                ruleId = "LT-PAY-402-LOOP";
                reason = $"HTTP 402 Payment Required loop breaker tripped ({recentTotal + 1} challenges in 60s, cap: {policy.Max402ChallengesPerMinute}/min) on '{domain}'.";
                return false;
            }

            snapshot.Challenges402.Add(new Challenge402Entry(nowMs, domain));
            if (snapshot.Challenges402.Count > MaxRetainedEntries)
            {
                snapshot.Challenges402.RemoveRange(0, snapshot.Challenges402.Count - MaxRetainedEntries);
            }

            if (!TrySaveUnlocked(snapshot, out var saveError))
            {
                ruleId = "LT-PAY-LEDGER-IO";
                reason = $"Unable to persist payment spend ledger ({saveError}); blocking HTTP 402 flow fail-closed.";
                return false;
            }

            ruleId = "ALLOW";
            reason = "HTTP 402 challenge within velocity cap.";
            return true;
            }
            finally
            {
                crossProcessLock?.Dispose();
            }
        }
    }

    private bool TryAcquireCrossProcessLock(out FileStream? lockStream, out string? error)
    {
        lockStream = null;
        error = null;
        try
        {
            var dir = Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var lockPath = _path + ".lock";
            var deadline = Environment.TickCount64 + 30_000;
            while (true)
            {
                try
                {
                    lockStream = new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 8, FileOptions.None);
                    return true;
                }
                catch (IOException ex)
                {
                    if (Environment.TickCount64 >= deadline)
                    {
                        error = ex.Message;
                        return false;
                    }

                    Thread.Sleep(150);
                }
                catch (UnauthorizedAccessException ex)
                {
                    error = ex.Message;
                    return false;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            error = ex.Message;
            return false;
        }
    }

    private static void PruneOldEntries(PaymentLedgerSnapshot snapshot, long nowMs)
    {
        snapshot.Payments.RemoveAll(e => nowMs - e.TimestampUnixMs > OneDayMs);
        snapshot.Challenges402.RemoveAll(e => nowMs - e.TimestampUnixMs > OneHourMs);
    }

    private bool TryLoadUnlocked(out PaymentLedgerSnapshot snapshot, out string? error)
    {
        error = null;
        if (!File.Exists(_path))
        {
            snapshot = new PaymentLedgerSnapshot();
            return true;
        }

        try
        {
            var raw = File.ReadAllText(_path, Encoding.UTF8);
            var parsed = JsonSerializer.Deserialize<PaymentLedgerSnapshot>(raw, JsonOptions);
            if (parsed is null)
            {
                snapshot = new PaymentLedgerSnapshot();
                error = "ledger deserialized to null";
                return false;
            }

            if (parsed.Payments is null || parsed.Challenges402 is null ||
                parsed.Payments.Any(entry => entry is null || entry.UsdAmount < 0m) ||
                parsed.Challenges402.Any(entry => entry is null))
            {
                snapshot = new PaymentLedgerSnapshot();
                error = "ledger is missing required payments/challenges arrays, contains null entries, or has negative spend amounts";
                return false;
            }

            snapshot = parsed;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            snapshot = new PaymentLedgerSnapshot();
            error = ex.Message;
            return false;
        }
    }

    private bool TrySaveUnlocked(PaymentLedgerSnapshot snapshot, out string? error)
    {
        error = null;
        try
        {
            var dir = Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var json = JsonSerializer.Serialize(snapshot, JsonOptions);
            var temp = _path + "." + Path.GetRandomFileName() + ".tmp";
            try
            {
                File.WriteAllText(temp, json, Encoding.UTF8);
                if (!OperatingSystem.IsWindows())
                {
                    try
                    {
                        File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                    }
                    catch
                    {
                        // Best-effort 0600 on Unix.
                    }
                }

                File.Move(temp, _path, overwrite: true);
            }
            finally
            {
                if (File.Exists(temp))
                {
                    File.Delete(temp);
                }
            }

            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            error = ex.Message;
            return false;
        }
    }
}
