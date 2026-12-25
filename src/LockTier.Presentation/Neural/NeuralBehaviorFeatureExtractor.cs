// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using System.Text.RegularExpressions;
using LockTier.Contracts.Neural;

namespace LockTier.Presentation;

/// <summary>
/// Deterministic Privacy Redactor + behavioral feature extractor matching
/// the LockTier Neural v1 feature schema bit-for-bit so LockTier desktop/service events
/// score identically across C# and the Rust (<c>locktier-neurald</c>) runtime.
/// </summary>
public static class NeuralBehaviorFeatureExtractor
{
    public const int NumFeatures = 32;

    private static readonly TimeSpan RxTimeout = TimeSpan.FromMilliseconds(100);

    private static readonly Dictionary<string, int> SurfaceToId = new(StringComparer.OrdinalIgnoreCase)
    {
        ["process_spawn"] = 0,
        ["network_flow"] = 1,
        ["dns_query"] = 2,
        ["clipboard_event"] = 3,
        ["mcp_agent_tool"] = 4,
        ["gateway_dlp"] = 5,
    };

    private static readonly Dictionary<string, float> ParentClassValues = new(StringComparer.OrdinalIgnoreCase)
    {
        ["system"] = 0.0f,
        ["ide"] = 0.15f,
        ["browser"] = 0.30f,
        ["shell"] = 0.45f,
        ["ai_agent"] = 0.65f,
        ["web_server"] = 0.85f,
        ["unknown"] = 1.0f,
    };

    private static readonly (Regex Pattern, string Replacement)[] RedactRules =
    [
        (new Regex(@"-----BEGIN (?:[A-Z0-9 ]*?)PRIVATE KEY(?: BLOCK)?-----[\s\S]{0,4096}?(?:-----END (?:[A-Z0-9 ]*?)PRIVATE KEY(?: BLOCK)?-----|$)", RegexOptions.Compiled, RxTimeout), "<PEM_KEY>"),
        (new Regex(@"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|hf_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{16,})\b", RegexOptions.Compiled, RxTimeout), "<SECRET>"),
        (new Regex(@"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", RegexOptions.Compiled, RxTimeout), "<JWT>"),
        (new Regex(@"(?i)([A-Z]:\\Users\\)[^\\\s""']+", RegexOptions.Compiled, RxTimeout), "$1<USER>"),
        (new Regex(@"(/(?:Users|home)/)[^/\s""']+", RegexOptions.Compiled, RxTimeout), "$1<USER>"),
        (new Regex(@"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", RegexOptions.Compiled, RxTimeout), "<EMAIL>"),
        (new Regex(@"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b", RegexOptions.Compiled, RxTimeout), "<UUID>"),
        (new Regex(@"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b", RegexOptions.Compiled, RxTimeout), "<PRIV_IP>"),
    ];

    private static readonly Regex MultiSpaceRx = new(@"\s{2,}", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex UrlRx = new(@"(?i)\b(?:https?|ftp|ssh)://[^\s""']+", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex IpLiteralRx = new(@"\b(?:\d{1,3}\.){3}\d{1,3}\b", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex HiddenFlagRx = new(@"(?i)(?:-[we]\s+hidden|\b-enc(?:odedcommand)?\b|\b-ec\b|\b-ep\s+bypass\b|\b-nop\b|\bmshta\b|\bcertutil\b.*-urlcache)", RegexOptions.Compiled, RxTimeout);

    private static bool IsZeroWidthOrBidi(int runeValue) =>
        runeValue is 0x200B or 0x200C or 0x200D or 0x200E or 0x200F
            or (>= 0x202A and <= 0x202E)
            or 0x2060
            or (>= 0x2066 and <= 0x2069)
            or 0xFEFF or 0x00AD;

    private static string SliceByRunes(string input, int maxRunes)
    {
        if (string.IsNullOrEmpty(input) || maxRunes <= 0)
        {
            return string.Empty;
        }

        var sb = new StringBuilder(Math.Min(input.Length, maxRunes * 2));
        var count = 0;
        foreach (var rune in input.EnumerateRunes())
        {
            if (count >= maxRunes)
            {
                break;
            }

            sb.Append(rune.ToString());
            count++;
        }

        return sb.ToString();
    }

    public static string RedactText(string? text, int maxLen = 384)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        // Strip invisible zero-width / BiDi / soft-hyphen evasion characters before redaction
        // using Unicode scalar values (Runes) to match Python code-point indexing bit-for-bit.
        var preSliced = SliceByRunes(text, maxLen * 2);
        var cleanSb = new StringBuilder(preSliced.Length);
        foreach (var rune in preSliced.EnumerateRunes())
        {
            if (!IsZeroWidthOrBidi(rune.Value))
            {
                cleanSb.Append(rune.ToString());
            }
        }

        var output = cleanSb.ToString();
        foreach (var (pattern, repl) in RedactRules)
        {
            try
            {
                output = pattern.Replace(output, repl);
            }
            catch (RegexMatchTimeoutException)
            {
            }
        }

        var sb = new StringBuilder(output.Length);
        foreach (var rune in output.EnumerateRunes())
        {
            if (rune.Value < 32 || rune.Value == 127)
            {
                sb.Append(' ');
            }
            else
            {
                sb.Append(rune.ToString());
            }
        }

        var collapsed = MultiSpaceRx.Replace(sb.ToString(), " ").Trim();
        return SliceByRunes(collapsed, maxLen);
    }

    public static (string CanonicalText, float[] Features, float DeltaTNorm) Extract(NormalizedBehaviorEvent ev)
    {
        ArgumentNullException.ThrowIfNull(ev);

        var redactedBody = RedactText(ev.Text, 384);
        var redactedDom = RedactText(ev.Domain, 128);
        var surfClean = (ev.Surface ?? string.Empty).Trim();
        var appClean = SliceByRunes((ev.AppFamily ?? "unknown").Trim().ToLowerInvariant(), 32);
        var parentClean = SliceByRunes((ev.ParentClass ?? "unknown").Trim().ToLowerInvariant(), 24);

        var parts = new List<string>(5)
        {
            $"[SURF:{surfClean}]",
            $"[APP:{appClean}]",
            $"[PARENT:{parentClean}]",
        };
        if (redactedDom.Length > 0) parts.Add($"[DOM:{redactedDom}]");
        if (redactedBody.Length > 0) parts.Add(redactedBody);
        var canonical = string.Join(" ", parts);

        var deltaMs = Math.Max(0.0, ev.DeltaTMs);
        var logDt = (float)Math.Min(1.0, Math.Log(1.0 + deltaMs) / 16.0);
        var ev10 = (float)Math.Min(1.0, Math.Log(1.0 + Math.Max(0, ev.EventsInLast10s)) / 5.0);
        var ev60 = (float)Math.Min(1.0, Math.Log(1.0 + Math.Max(0, ev.EventsInLast60s)) / 6.0);
        var burst = (float)Math.Min(1.0, ev.EventsInLast10s / Math.Max(1.0, ev.EventsInLast60s));

        var surfId = SurfaceToId.TryGetValue(surfClean, out var sid) ? sid / 5.0f : 0.0f;
        var parentVal = ParentClassValues.TryGetValue(parentClean, out var pv) ? pv : 1.0f;

        var runeCount = 0;
        var nonAsciiCount = 0;
        foreach (var rune in redactedBody.EnumerateRunes())
        {
            runeCount++;
            if (rune.Value > 127)
            {
                nonAsciiCount++;
            }
        }

        var pipes = 0;
        for (var i = 0; i < redactedBody.Length; i++)
        {
            var ch = redactedBody[i];
            if (ch == '|' || ch == ';') pipes++;
            else if (ch == '&' && i + 1 < redactedBody.Length && redactedBody[i + 1] == '&')
            {
                pipes++;
                i++;
            }
        }

        var textLenNorm = (float)Math.Min(1.0, Math.Log(1.0 + runeCount) / 7.0);
        var entNorm = (float)Math.Min(1.0, ShannonEntropy(redactedBody) / 6.0);
        var b64Ratio = LongestBase64Ratio(redactedBody, runeCount);
        var nonAsciiRatio = (float)Math.Min(1.0, nonAsciiCount / Math.Max(1.0, runeCount));
        var pipeChains = (float)Math.Min(1.0, pipes / 6.0);
        var urlCnt = (float)Math.Min(1.0, UrlRx.Count(redactedBody) / 4.0);
        var hasIp = IpLiteralRx.IsMatch(redactedBody) ? 1.0f : 0.0f;
        var hasHidden = HiddenFlagRx.IsMatch(redactedBody) ? 1.0f : 0.0f;
        var (dnsEnt, dnsDepth) = DnsStats(redactedDom);

        var feats = new float[NumFeatures]
        {
            surfId,
            logDt,
            ev10,
            ev60,
            burst,
            ev.IsSignedBinary ? 1.0f : 0.0f,
            ev.IsSystemDir ? 1.0f : 0.0f,
            ev.IsTempOrDownloads ? 1.0f : 0.0f,
            parentVal,
            ev.IsLolbin ? 1.0f : 0.0f,
            ev.ElevatedFlag ? 1.0f : 0.0f,
            textLenNorm,
            entNorm,
            b64Ratio,
            nonAsciiRatio,
            pipeChains,
            urlCnt,
            hasIp,
            hasHidden,
            ev.DestIsPublic ? 1.0f : 0.0f,
            ev.DestIsNewEndpoint ? 1.0f : 0.0f,
            PortBucket(ev.DestPort),
            dnsEnt,
            dnsDepth,
            ev.IsProtectedInfraDomain ? 1.0f : 0.0f,
            ev.DeterministicRuleHit ? 1.0f : 0.0f,
            (float)Math.Clamp(ev.DeterministicConfidence, 0.0, 1.0),
            ev.McpSchemaPinned ? 1.0f : 0.0f,
            ev.TouchesSensitivePath ? 1.0f : 0.0f,
            ev.PaymentIntentFlag ? 1.0f : 0.0f,
            (float)Math.Min(1.0, Math.Max(0, ev.DlpHitCount) / 5.0),
            ev.ClipboardClearedRecently ? 1.0f : (ev.UserTrustedApp ? 0.5f : 0.0f),
        };

        return (canonical, feats, logDt);
    }

    private static double ShannonEntropy(string s)
    {
        if (string.IsNullOrEmpty(s)) return 0.0;
        var freq = new Dictionary<int, int>();
        var total = 0;
        foreach (var rune in s.EnumerateRunes())
        {
            total++;
            freq[rune.Value] = freq.TryGetValue(rune.Value, out var c) ? c + 1 : 1;
        }

        if (total == 0) return 0.0;
        var n = (double)total;
        var ent = 0.0;
        foreach (var count in freq.Values)
        {
            var p = count / n;
            ent -= p * Math.Log2(p);
        }

        return ent;
    }

    private static float LongestBase64Ratio(string s, int runeCount)
    {
        if (string.IsNullOrEmpty(s) || runeCount <= 0) return 0.0f;
        var best = 0;
        var cur = 0;
        foreach (var rune in s.EnumerateRunes())
        {
            var v = rune.Value;
            var isB64 = (v is >= 'A' and <= 'Z') || (v is >= 'a' and <= 'z') || (v is >= '0' and <= '9') || v is '+' or '/' or '=';
            if (isB64)
            {
                cur++;
                if (cur > best) best = cur;
            }
            else
            {
                cur = 0;
            }
        }

        return best >= 24 ? (float)Math.Min(1.0, best / Math.Max(1.0, runeCount)) : 0.0f;
    }

    private static (float Entropy, float Depth) DnsStats(string domain)
    {
        if (string.IsNullOrWhiteSpace(domain) || !domain.Contains('.', StringComparison.Ordinal))
        {
            return (0.0f, 0.0f);
        }

        var labels = domain.Trim('.').Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (labels.Length == 0) return (0.0f, 0.0f);
        var longest = labels[0];
        for (var i = 1; i < labels.Length; i++)
        {
            if (labels[i].Length > longest.Length) longest = labels[i];
        }

        return (
            (float)Math.Min(1.0, ShannonEntropy(longest) / 5.0),
            (float)Math.Min(1.0, labels.Length / 8.0));
    }

    private static float PortBucket(int port)
    {
        if (port <= 0) return 0.0f;
        if (port is 53 or 80 or 443 or 853) return 0.2f;
        if (port is 22 or 3000 or 5000 or 5432 or 6379 or 8000 or 8080 or 8443 or 9200 or 9700) return 0.4f;
        if (port is 4444 or 1337 or 31337 or 6667 or 9001 or 9050 or 9222) return 0.9f;
        if (port < 1024) return 0.5f;
        return 0.65f;
    }
}
