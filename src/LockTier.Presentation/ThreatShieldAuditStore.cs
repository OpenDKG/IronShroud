// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;

namespace LockTier.Presentation;

public sealed record ThreatShieldHitRecord(
    DateTimeOffset TimestampUtc,
    string Indicator,
    string Category,
    string Decision,
    string ProcessOrSource,
    string Detail,
    string? FilePath = null)
{
    public string TimeLabel => TimestampUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);

    public string DateTimeLabel => TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
    public bool IsBlocked => string.Equals(Decision, "BLOCKED", StringComparison.OrdinalIgnoreCase);
    public bool IsFlagged => string.Equals(Decision, "FLAGGED", StringComparison.OrdinalIgnoreCase);
    public bool CanQuarantine => !string.IsNullOrWhiteSpace(FilePath);
}

public sealed record ThreatShieldSnapshot(
    int TotalChecked,
    int BlockedCount,
    int AuditedCount,
    int FlaggedCount,
    IReadOnlyList<ThreatShieldHitRecord> RecentHits,
    IReadOnlyList<AgentBlockBar> CategoryBars);

/// <summary>
/// Lightweight cross-platform local audit store for Cloud Threat Shield hits and checks.
/// Persists recent hits to <c>threatshield-audit.jsonl</c> in LockTier's app-data folder.
/// </summary>
public sealed class ThreatShieldAuditStore
{
    private const int MaxInMemoryHits = 2000;
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly object _gate = new();
    private readonly List<ThreatShieldHitRecord> _hits = new();
    private readonly HashSet<string> _trustedIndicators = new(StringComparer.OrdinalIgnoreCase);
    private int _totalChecked;
    private int _blockedCount;
    private int _auditedCount;
    private int _flaggedCount;

    public ThreatShieldAuditStore(string? localAppData = null)
    {
        var baseDir = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(baseDir))
        {
            baseDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                ".local",
                "share");
        }

        AuditPath = Path.Combine(baseDir, "LockTier", "threatshield-audit.jsonl");
        TrustedPath = Path.Combine(baseDir, "LockTier", "trusted-indicators.json");
        LoadTrusted();
        LoadExisting();
    }

    public string AuditPath { get; }

    public string TrustedPath { get; }

    public int TrustedCount
    {
        get
        {
            lock (_gate)
            {
                return _trustedIndicators.Count;
            }
        }
    }

    public bool IsTrusted(string? indicator)
    {
        var key = (indicator ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(key))
        {
            return false;
        }

        lock (_gate)
        {
            return _trustedIndicators.Contains(key);
        }
    }

    public bool TrustIndicator(string? indicator)
    {
        var key = (indicator ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(key))
        {
            return false;
        }

        lock (_gate)
        {
            var added = _trustedIndicators.Add(key);
            var removed = _hits.RemoveAll(h => string.Equals(h.Indicator, key, StringComparison.OrdinalIgnoreCase));
            if (removed > 0)
            {
                RecalculateCountsLocked();
                RewriteAuditToDiskLocked();
            }

            if (added)
            {
                SaveTrustedLocked();
            }

            if (!added && removed == 0)
            {
                return false;
            }
        }

        Updated?.Invoke(this, EventArgs.Empty);
        return true;
    }

    public void ClearTrustedIndicators()
    {
        lock (_gate)
        {
            if (_trustedIndicators.Count == 0)
            {
                return;
            }

            _trustedIndicators.Clear();
            SaveTrustedLocked();
        }

        Updated?.Invoke(this, EventArgs.Empty);
    }

    public event EventHandler? Updated;

    public void RecordCleanCheck()
    {
        lock (_gate)
        {
            _totalChecked++;
        }

        Updated?.Invoke(this, EventArgs.Empty);
    }

    public void RecordHit(
        string indicator,
        string category,
        string decision,
        string processOrSource,
        string detail,
        string? filePath = null)
    {
        var normalizedIndicator = (indicator ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(normalizedIndicator))
        {
            return;
        }

        var normalizedCategory = NormalizeCategoryLabel(category);
        var normalizedDecision = (decision ?? "AUDITED").Trim().ToUpperInvariant();
        var record = new ThreatShieldHitRecord(
            DateTimeOffset.UtcNow,
            normalizedIndicator,
            normalizedCategory,
            normalizedDecision,
            string.IsNullOrWhiteSpace(processOrSource) ? "LockTier Threat Shield" : processOrSource.Trim(),
            (detail ?? string.Empty).Trim(),
            string.IsNullOrWhiteSpace(filePath) ? null : filePath.Trim());

        lock (_gate)
        {
            if (_trustedIndicators.Contains(normalizedIndicator))
            {
                _totalChecked++;
                return;
            }

            _totalChecked++;
            if (normalizedDecision == "BLOCKED")
            {
                _blockedCount++;
            }
            else if (normalizedDecision == "FLAGGED")
            {
                _flaggedCount++;
            }
            else
            {
                _auditedCount++;
            }

            _hits.Insert(0, record);
            if (_hits.Count > MaxInMemoryHits)
            {
                _hits.RemoveRange(MaxInMemoryHits, _hits.Count - MaxInMemoryHits);
            }

            AppendToDisk(record);
        }

        Updated?.Invoke(this, EventArgs.Empty);
    }

    public ThreatShieldSnapshot GetSnapshot()
    {
        lock (_gate)
        {
            var byCategory = _hits
                .GroupBy(h => h.Category, StringComparer.OrdinalIgnoreCase)
                .Select(g => new AgentBlockBar(g.Key, g.Count()))
                .OrderByDescending(b => b.Count)
                .ThenBy(b => b.Label, StringComparer.OrdinalIgnoreCase)
                .ToArray();

            return new ThreatShieldSnapshot(
                _totalChecked,
                _blockedCount,
                _auditedCount,
                _flaggedCount,
                _hits.ToArray(),
                byCategory);
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _hits.Clear();
            _totalChecked = 0;
            _blockedCount = 0;
            _auditedCount = 0;
            _flaggedCount = 0;
            try
            {
                if (File.Exists(AuditPath))
                {
                    File.Delete(AuditPath);
                }
            }
            catch
            {
                // Best-effort cleanup.
            }
        }

        Updated?.Invoke(this, EventArgs.Empty);
    }

    public static string NormalizeCategoryLabel(string? raw)
    {
        var key = (raw ?? string.Empty).Trim().ToLowerInvariant();
        return key switch
        {
            "security:malware" or "malware" => "Malware",
            "security:phishing" or "phishing" => "Phishing",
            "security:spyware" or "spyware" => "Spyware",
            "security:ai_supply_chain" or "security:ai-agent" or "ai_supply_chain" => "AI Supply Chain",
            "privacy:tracker" or "tracker" or "trackers" => "Trackers",
            "privacy:ad" or "privacy:adblock" or "ads" or "adblock" => "Ads",
            "" => "Malware",
            _ => key.Contains(':') ? Capitalize(key[(key.LastIndexOf(':') + 1)..]) : Capitalize(key),
        };
    }

    private static string Capitalize(string s)
    {
        if (string.IsNullOrWhiteSpace(s))
        {
            return "Threats";
        }

        var clean = s.Replace('_', ' ').Replace('-', ' ').Trim();
        return char.ToUpperInvariant(clean[0]) + clean[1..];
    }

    private void LoadExisting()
    {
        try
        {
            if (!File.Exists(AuditPath))
            {
                return;
            }

            var lines = File.ReadAllLines(AuditPath);
            for (var i = Math.Max(0, lines.Length - MaxInMemoryHits); i < lines.Length; i++)
            {
                var line = lines[i].Trim();
                if (string.IsNullOrEmpty(line))
                {
                    continue;
                }

                try
                {
                    var rec = JsonSerializer.Deserialize<ThreatShieldHitRecord>(line, JsonOptions);
                    if (rec is null)
                    {
                        continue;
                    }

                    // Auto-prune legacy false-positive Community Live Flags for protected CDN/Telegram infrastructure,
                    // user-trusted indicators, and legacy unclean-termination noise logged as Spyware.
                    if (_trustedIndicators.Contains(rec.Indicator) ||
                        string.Equals(rec.Indicator, "ioc:behavior:locktier-unclean-termination", StringComparison.OrdinalIgnoreCase) ||
                        (rec.IsFlagged &&
                         rec.ProcessOrSource.StartsWith("Community Live Flag", StringComparison.OrdinalIgnoreCase) &&
                         LocalThreatHeuristics.IsProtectedInfrastructureIndicator(rec.Indicator)))
                    {
                        continue;
                    }

                    _hits.Insert(0, rec);
                    _totalChecked++;
                    if (rec.IsBlocked)
                    {
                        _blockedCount++;
                    }
                    else if (rec.IsFlagged)
                    {
                        _flaggedCount++;
                    }
                    else
                    {
                        _auditedCount++;
                    }
                }
                catch
                {
                    // Skip malformed line.
                }
            }
        }
        catch
        {
            // Start with empty store if file cannot be read.
        }
    }

    private void AppendToDisk(ThreatShieldHitRecord record)
    {
        try
        {
            var dir = Path.GetDirectoryName(AuditPath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var line = JsonSerializer.Serialize(record, JsonOptions);
            File.AppendAllText(AuditPath, line + "\n", new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        catch
        {
            // Never crash UI on disk persistence errors.
        }
    }

    private void RecalculateCountsLocked()
    {
        _blockedCount = 0;
        _flaggedCount = 0;
        _auditedCount = 0;
        foreach (var h in _hits)
        {
            if (h.IsBlocked)
            {
                _blockedCount++;
            }
            else if (h.IsFlagged)
            {
                _flaggedCount++;
            }
            else
            {
                _auditedCount++;
            }
        }
    }

    private void RewriteAuditToDiskLocked()
    {
        try
        {
            var dir = Path.GetDirectoryName(AuditPath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }

            // Persist oldest-first to match LoadExisting() insertion order.
            var sb = new StringBuilder();
            for (var i = _hits.Count - 1; i >= 0; i--)
            {
                sb.AppendLine(JsonSerializer.Serialize(_hits[i], JsonOptions));
            }

            File.WriteAllText(AuditPath, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        catch
        {
            // Best-effort rewrite.
        }
    }

    private void LoadTrusted()
    {
        try
        {
            if (!File.Exists(TrustedPath))
            {
                return;
            }

            var json = File.ReadAllText(TrustedPath);
            var list = JsonSerializer.Deserialize<string[]>(json, JsonOptions);
            if (list is null)
            {
                return;
            }

            foreach (var item in list)
            {
                var trimmed = (item ?? string.Empty).Trim();
                if (!string.IsNullOrEmpty(trimmed))
                {
                    _trustedIndicators.Add(trimmed);
                }
            }
        }
        catch
        {
            // Ignore corrupted trusted file.
        }
    }

    private void SaveTrustedLocked()
    {
        try
        {
            var dir = Path.GetDirectoryName(TrustedPath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }

            var sorted = _trustedIndicators.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray();
            var json = JsonSerializer.Serialize(sorted, JsonOptions);
            File.WriteAllText(TrustedPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        catch
        {
            // Best-effort persistence.
        }
    }
}
