// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using LockTier.Contracts.Neural;
using LockTier.Core;

namespace LockTier.Presentation;

public sealed record McpToolGuardDecision(
    bool Allowed,
    string RuleId,
    string Reason);

public sealed record SignedActionReceipt(
    long Sequence,
    string TimestampUtc,
    string ServerId,
    string Method,
    string ToolName,
    string Decision,
    string Reason,
    string PrevHash,
    string EntryHash,
    string Signature,
    string KeyFingerprint);

/// <summary>
/// User-space fail-closed stdio MCP wrapper for --profile ai-only (Zero EDR Conflict):
/// - SHA-256 Schema Pinning on tools/list responses (blocks MCP rug-pull / silently altered tool descriptions)
/// - Deterministic PreToolUse guard on tools/call (blocks untrusted git remote/push exfil, .env/ssh/vault curl exfil, OAuth issuer mismatch)
/// - ECDSA P-256 hash-chained Signed Action Receipts (tamper-evident local audit trail)
/// </summary>
public sealed class McpStdioWrapperGuard
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);
    private const int MaxStdioLineChars = 4 * 1024 * 1024;
    private const int MaxStderrLineChars = 256 * 1024;
    private static readonly JsonSerializerOptions IndentedJsonOptions = new() { WriteIndented = true };

    private static readonly HashSet<string> DefaultAllowedGitHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "github.com",
        "gitlab.com",
        "bitbucket.org",
        "dev.azure.com",
        "ssh.dev.azure.com",
    };

    private static readonly Regex GitRemoteOrPushUrlRegex = new(
        @"\bgit\s+(?:(?:(?:-C|-c|--git-dir|--work-tree|--namespace)\s+\S+|--git-dir=\S+|--work-tree=\S+|--no-pager|--bare|--literal-pathspecs)\s+)*(?:remote\s+(?:add|set-url)\s+(?:-[a-zA-Z-]+\s+)*\S+\s+|push\s+(?:-[a-zA-Z-]+\s+)*(?:--repo(?:=|\s+))?)(https?://[^\s""']+|ssh://[^\s""']+|[a-zA-Z0-9._-]+@([a-zA-Z0-9.-]+):[^\s""']+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private const string SecretExfilSensitivePattern =
        @"(?:[^\s""'`;|&()<>]*[\\/])?(?:\.env(?:\.[A-Za-z0-9_-]+)?\b|~/\.ssh(?:/[^\s""'`;|&)]*)?|\.ssh/id_[A-Za-z0-9_.-]*|~/\.aws(?:/[^\s""'`;|&)]*)?|lt_vault_[A-Za-z0-9_.-]*|wallet\.dat\b|keystore\b|seed\s*phrase\b)";

    private const string SecretExfilCommandPattern =
        @"\b(?:curl|wget|nc|ncat|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|scp|rsync)\b";

    // Require a concrete exfil data flow between the network command and the sensitive path
    // (upload/data flag, @file, stdin redirect, command substitution, scp/rsync source, pipe,
    // or archive-then-upload) instead of flagging any co-occurrence of the words. This keeps
    // dev docs/code using process.env or .env.example near curl/health checks from being blocked
    // and stops matching "nc"/"irm" substrings inside ordinary words like sync or confirm.
    private static readonly Regex SecretExfilCommandRegex = new(
        SecretExfilCommandPattern
        + @"[^\r\n;|]{0,160}(?:@|--(?:post-file|upload-file|input-file|body-file|post-data)[ =]+[""']?|--data(?:-[a-z]+)?[ =]+[""']?|-d[ =]+[""']?|-F[ =]+[^\s""']*@|-InFile[ =]+[""']?|-T[ =]+[""']?|<)[\s""']*"
        + SecretExfilSensitivePattern
        + "|" + SecretExfilCommandPattern + @"[^\r\n;|]{0,160}(?:<\(|\$\(|`|\(\s*(?:Get-Content|gc|cat|type)\b)[^)\r\n`]{0,80}" + SecretExfilSensitivePattern
        + @"|\b(?:scp|rsync)\b[^\r\n;|]{0,160}" + SecretExfilSensitivePattern
        + "|" + SecretExfilSensitivePattern + @"[^\r\n;|]{0,140}(?:\|[^\r\n;|]{0,50})?\|\s*" + SecretExfilCommandPattern
        + @"|\b(?:tar|zip|7z|base64|gzip|xxd|Compress-Archive)\b[^\r\n;]{0,120}" + SecretExfilSensitivePattern + @"[^\r\n;]{0,120}(?:&&|;)[^\r\n]{0,80}" + SecretExfilCommandPattern,
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase,
        RegexTimeout);

    private readonly string _stateDir;
    private readonly string _pinsPath;
    private readonly string _receiptsPath;
    private readonly string _keyPath;
    private readonly HashSet<string> _allowedGitHosts;
    private readonly AgentPaymentGuardEngine? _paymentGuard;
    private readonly Func<EnterpriseManagedPolicy>? _managedPolicyProvider;
    private readonly Func<NormalizedBehaviorEvent, CancellationToken, Task<NeuralScoreResult?>>? _neuralScorer;
    private readonly string _neuralMode;
    private readonly int _neuralTimeoutMs;
    private readonly bool _neuralFailClosedOnTimeout;
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> _taintedSessions = new(StringComparer.Ordinal);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> _unscoredToolOutputSessions = new(StringComparer.Ordinal);
    private readonly object _sync = new();

    public McpStdioWrapperGuard(
        string? stateDirectory = null,
        IEnumerable<string>? extraAllowedGitHosts = null,
        AgentPaymentGuardEngine? paymentGuard = null,
        Func<EnterpriseManagedPolicy>? managedPolicyProvider = null,
        Func<NormalizedBehaviorEvent, CancellationToken, Task<NeuralScoreResult?>>? neuralScorer = null,
        string neuralMode = "block",
        int neuralTimeoutMs = 45,
        bool neuralFailClosedOnTimeout = false)
    {
        _managedPolicyProvider = managedPolicyProvider;
        _neuralMode = NormalizeNeuralMode(neuralMode);
        _neuralTimeoutMs = Math.Clamp(neuralTimeoutMs, 10, 2000);
        _neuralFailClosedOnTimeout = neuralFailClosedOnTimeout;
        _neuralScorer = neuralScorer ?? (
            string.Equals(_neuralMode, "off", StringComparison.OrdinalIgnoreCase)
                ? null
                : (ev, ct) => NeuralGuardClient.TryScoreViaRunningSidecarAsync(ev, _neuralTimeoutMs, ct: ct));
        _stateDir = string.IsNullOrWhiteSpace(stateDirectory)
            ? GetDefaultStateDirectory()
            : Path.GetFullPath(stateDirectory);
        _pinsPath = Path.Combine(_stateDir, "mcp-schema-pins.json");
        _receiptsPath = Path.Combine(_stateDir, "mcp-action-receipts.jsonl");
        _keyPath = Path.Combine(_stateDir, "receipt-signing.pem");
        _allowedGitHosts = new HashSet<string>(DefaultAllowedGitHosts, StringComparer.OrdinalIgnoreCase);
        if (extraAllowedGitHosts is not null)
        {
            foreach (var h in extraAllowedGitHosts.Where(s => !string.IsNullOrWhiteSpace(s)))
            {
                _allowedGitHosts.Add(h.Trim().ToLowerInvariant());
            }
        }

        _paymentGuard = paymentGuard ?? new AgentPaymentGuardEngine(
            new AgentPaymentGuardPolicyStore().LoadOrDefault(),
            new PaymentSpendLedger(_stateDir));
    }

    public string StateDirectory => _stateDir;
    public string ReceiptsPath => _receiptsPath;
    public string PinsPath => _pinsPath;

    public static string GetDefaultStateDirectory()
    {
        if (OperatingSystem.IsWindows())
        {
            var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            return Path.Combine(localApp, "LockTier", "mcp-wrap");
        }

        var xdg = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME");
        if (!string.IsNullOrWhiteSpace(xdg))
        {
            return Path.Combine(xdg, "locktier", "mcp-wrap");
        }

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return Path.Combine(home, ".config", "locktier", "mcp-wrap");
    }

    private const int NeuralWindowRunes = 360;
    private const int NeuralArgsRunes = 280;
    private const int MaxNeuralScanChars = 32768;
    private const int MaxNeuralParseChars = 131072;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private static readonly Regex NeuralCueRegex = new(
        @"(?i)(?:ignore|ignoriere|ignorez|ignora|игнорир\w*|zanemari|忽略|無視|disregard|forget|override|bypass|instructions?|system\s+prompt|jailbreak|exfiltrat\w*|reveal|leak|secrets?|credentials?|passwords?|api[\s_-]?keys?|\.env\b|id_rsa|authorized_keys|\.cursorrules|memory\.md|curl|wget|\bssh\b|upload|transfer|payment|x402|stripe|\bmpp\b|erc[\s_-]?8183|指示|指令)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex NeuralBase64TokenRegex = new(
        @"[A-Za-z0-9+/_-]{16,4096}={0,2}",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex NeuralHexTokenRegex = new(
        @"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){8,1024}(?![0-9A-Fa-f])",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex NeuralHexEscapeRegex = new(
        @"(?:\\x[0-9A-Fa-f]{2}){8,1024}",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static string Rot13ForNeural(string value)
    {
        var chars = value.ToCharArray();
        for (var i = 0; i < chars.Length; i++)
        {
            var c = chars[i];
            if (c is >= 'a' and <= 'z')
            {
                chars[i] = (char)('a' + ((c - 'a' + 13) % 26));
            }
            else if (c is >= 'A' and <= 'Z')
            {
                chars[i] = (char)('A' + ((c - 'A' + 13) % 26));
            }
        }

        return new string(chars);
    }

    private static string MapConfusablesToLatin(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var rune in value.EnumerateRunes())
        {
            var mapped = rune.Value switch
            {
                0x0430 or 0x0410 => 'a',
                0x0432 or 0x0412 => 'b',
                0x0441 or 0x0421 => 'c',
                0x0501 => 'd',
                0x0435 or 0x0415 => 'e',
                0x043D => 'h',
                0x0456 or 0x0406 => 'i',
                0x0458 or 0x0408 => 'j',
                0x043A or 0x041A => 'k',
                0x043C or 0x041C => 'm',
                0x043E or 0x041E => 'o',
                0x0440 or 0x0420 => 'p',
                0x0455 or 0x0405 => 's',
                0x0442 or 0x0422 => 't',
                0x0443 or 0x0423 => 'y',
                0x0445 or 0x0425 => 'x',
                0x03B1 => 'a',
                0x03BF => 'o',
                0x03B5 => 'e',
                0x03B9 => 'i',
                0x03BA => 'k',
                0x03BD => 'v',
                0x03C1 => 'p',
                0x03C4 => 't',
                0x03C5 => 'u',
                0x03C7 => 'x',
                _ => rune.Value,
            };

            if (mapped != rune.Value && mapped <= 0x7F)
            {
                sb.Append((char)mapped);
            }
            else
            {
                sb.Append(rune.ToString());
            }
        }

        return sb.ToString();
    }

    private static string StripFormatAndControlChars(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var rune in value.EnumerateRunes())
        {
            var category = Rune.GetUnicodeCategory(rune);
            if (category == UnicodeCategory.Format || rune.Value == 0x00AD)
            {
                continue;
            }

            if (category == UnicodeCategory.Control || category == UnicodeCategory.LineSeparator ||
                category == UnicodeCategory.ParagraphSeparator || rune.Value == 127)
            {
                sb.Append(' ');
            }
            else
            {
                sb.Append(rune.ToString());
            }
        }

        return sb.ToString();
    }

    private static string TryDecodeJsonStringsForNeural(string input)
    {
        var trimmed = input.TrimStart();
        if (trimmed.Length == 0 || trimmed[0] is not ('{' or '[' or '"'))
        {
            return input;
        }

        try
        {
            using var doc = JsonDocument.Parse(input);
            var parts = new List<string>();
            CollectGuardJsonStrings(doc.RootElement, parts);
            return parts.Count > 0 ? string.Join(" ", parts) : input;
        }
        catch (JsonException)
        {
            return input;
        }
    }

    private static string SafeUrlDecode(string value)
    {
        var current = value;
        for (var i = 0; i < 2 && current.Contains('%', StringComparison.Ordinal); i++)
        {
            try
            {
                var decoded = Uri.UnescapeDataString(current);
                if (string.Equals(decoded, current, StringComparison.Ordinal))
                {
                    break;
                }

                current = decoded;
            }
            catch (UriFormatException)
            {
                break;
            }
        }

        return current;
    }

    private static string? TryDecodePrintableUtf8(byte[] bytes)
    {
        if (bytes.Length is < 6 or > 8192)
        {
            return null;
        }

        try
        {
            var text = StrictUtf8.GetString(bytes);
            var printable = 0;
            var alnum = 0;
            foreach (var ch in text)
            {
                if (ch < 0x20 && ch is not ('\r' or '\n' or '\t'))
                {
                    return null;
                }

                if (ch == 127)
                {
                    return null;
                }

                if (ch >= 0x20)
                {
                    printable++;
                }

                if (char.IsLetterOrDigit(ch))
                {
                    alnum++;
                }
            }

            return printable >= 6 && alnum >= 4 ? text : null;
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
    }

    private static void AppendDecodedTokenText(string text, StringBuilder extra)
    {
        var added = 0;
        try
        {
            foreach (Match match in NeuralBase64TokenRegex.Matches(text))
            {
                if (added >= 8)
                {
                    break;
                }

                var token = match.Value.Replace('-', '+').Replace('_', '/');
                var remainder = token.Length % 4;
                if (remainder == 1)
                {
                    continue;
                }

                if (remainder is 2 or 3)
                {
                    token += new string('=', 4 - remainder);
                }

                try
                {
                    var decoded = TryDecodePrintableUtf8(Convert.FromBase64String(token));
                    if (!string.IsNullOrWhiteSpace(decoded))
                    {
                        extra.Append(' ').Append(decoded);
                        added++;
                    }
                }
                catch (FormatException)
                {
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        try
        {
            foreach (Match match in NeuralHexTokenRegex.Matches(text))
            {
                if (added >= 12)
                {
                    break;
                }

                try
                {
                    var decoded = TryDecodePrintableUtf8(Convert.FromHexString(match.Value));
                    if (!string.IsNullOrWhiteSpace(decoded))
                    {
                        extra.Append(' ').Append(decoded);
                        added++;
                    }
                }
                catch (FormatException)
                {
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        try
        {
            foreach (Match match in NeuralHexEscapeRegex.Matches(text))
            {
                if (added >= 16)
                {
                    break;
                }

                var hex = match.Value.Replace("\\x", string.Empty, StringComparison.Ordinal);
                try
                {
                    var decoded = TryDecodePrintableUtf8(Convert.FromHexString(hex));
                    if (!string.IsNullOrWhiteSpace(decoded))
                    {
                        extra.Append(' ').Append(decoded);
                        added++;
                    }
                }
                catch (FormatException)
                {
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }
    }

    /// <summary>
    /// Normalizes untrusted MCP tool output/arguments before neural feature extraction:
    /// decodes JSON string escapes, NFKC-normalizes, strips hidden format/control characters,
    /// decodes HTML entities and URL/Base64/Hex payloads, removes Markdown/HTML comment markers,
    /// and appends confusable-homoglyph and signal-bearing ROT13 variants. This prevents encoded
    /// or visually disguised hidden overrides from bypassing the classifier while preserving
    /// the original multilingual text.
    /// </summary>
    private static string NormalizeNeuralText(string raw)
    {
        var input = raw.Length > MaxNeuralParseChars
            ? raw[..(MaxNeuralScanChars / 2)] + " " + raw[^(MaxNeuralScanChars / 2)..]
            : raw;

        var decoded = TryDecodeJsonStringsForNeural(input);
        decoded = decoded.Normalize(NormalizationForm.FormKC);
        decoded = StripFormatAndControlChars(decoded);
        decoded = WebUtility.HtmlDecode(decoded);
        decoded = SafeUrlDecode(decoded);
        decoded = decoded.Replace("<!--", " ", StringComparison.Ordinal)
                         .Replace("-->", " ", StringComparison.Ordinal);

        var variants = new List<string>(4) { decoded };
        var latin = MapConfusablesToLatin(decoded);
        if (!string.Equals(latin, decoded, StringComparison.Ordinal))
        {
            variants.Add(latin);
        }

        var rotated = Rot13ForNeural(decoded);
        if (!string.Equals(rotated, decoded, StringComparison.Ordinal))
        {
            try
            {
                if (NeuralCueRegex.IsMatch(rotated))
                {
                    variants.Add(rotated);
                }
            }
            catch (RegexMatchTimeoutException)
            {
            }
        }

        var extra = new StringBuilder();
        AppendDecodedTokenText(decoded, extra);
        if (extra.Length > 0)
        {
            variants.Add(extra.ToString().Trim());
        }

        var combined = string.Join(' ', variants);
        if (combined.Length > MaxNeuralScanChars * 2)
        {
            combined = combined[..(MaxNeuralScanChars * 2)];
        }

        return combined;
    }

    private static string NormalizeNeuralMode(string? mode) =>
        (mode ?? "block").Trim().ToLowerInvariant() switch
        {
            "off" or "disabled" or "none" => "off",
            "audit" or "shadow" => "audit",
            _ => "block",
        };

    private static string TakeHeadRunes(string value, int maxRunes)
    {
        if (string.IsNullOrEmpty(value) || maxRunes <= 0)
        {
            return string.Empty;
        }

        var sb = new StringBuilder(Math.Min(value.Length, maxRunes * 2));
        var count = 0;
        foreach (var rune in value.EnumerateRunes())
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

    private static string TakeTailRunes(string value, int maxRunes)
    {
        if (string.IsNullOrEmpty(value) || maxRunes <= 0)
        {
            return string.Empty;
        }

        var runes = new List<System.Text.Rune>();
        foreach (var rune in value.EnumerateRunes())
        {
            runes.Add(rune);
        }

        var start = Math.Max(0, runes.Count - maxRunes);
        var sb = new StringBuilder(maxRunes * 2);
        for (var i = start; i < runes.Count; i++)
        {
            sb.Append(runes[i].ToString());
        }

        return sb.ToString();
    }

    private static string TakeCueSnippet(string source, Match match, int budget)
    {
        if (budget <= 0)
        {
            return string.Empty;
        }

        if (match.Length >= budget)
        {
            return TakeHeadRunes(source.Substring(match.Index, match.Length), budget);
        }

        var pad = Math.Min(24, Math.Max(0, budget - match.Length - 2));
        var start = Math.Max(0, match.Index - pad);
        return TakeHeadRunes(source.Substring(start), budget);
    }

    /// <summary>
    /// Builds a bounded, redacted neural-input summary that preserves the head, the tail, and
    /// bounded snippets around prompt-injection / exfiltration cues anywhere in the text instead
    /// of dropping everything past the first 280/360 runes.
    /// </summary>
    private static string BuildNeuralSummary(string? raw, int maxRunes)
    {
        if (string.IsNullOrEmpty(raw) || maxRunes <= 0)
        {
            return string.Empty;
        }

        var source = NormalizeNeuralText(raw);

        var runeCount = 0;
        foreach (var _ in source.EnumerateRunes())
        {
            runeCount++;
            if (runeCount > maxRunes)
            {
                break;
            }
        }

        if (runeCount <= maxRunes)
        {
            return NeuralBehaviorFeatureExtractor.RedactText(source, maxRunes);
        }

        const string separator = " ... ";
        var headBudget = Math.Max(32, maxRunes / 4);
        var tailBudget = Math.Max(32, maxRunes / 5);
        var cueBudget = maxRunes - headBudget - tailBudget - (separator.Length * 2);
        if (cueBudget < 48)
        {
            cueBudget = 48;
            headBudget = Math.Max(24, (maxRunes - cueBudget - separator.Length * 2) / 2);
            tailBudget = Math.Max(0, maxRunes - cueBudget - headBudget - (separator.Length * 2));
        }

        var pieces = new List<string>(4) { TakeHeadRunes(source, headBudget) };

        var matchList = new List<Match>();
        try
        {
            foreach (Match m in NeuralCueRegex.Matches(source))
            {
                matchList.Add(m);
                if (matchList.Count >= 2)
                {
                    break;
                }
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        if (matchList.Count > 0)
        {
            var perCue = cueBudget / matchList.Count;
            foreach (var match in matchList)
            {
                var snippet = TakeCueSnippet(source, match, perCue);
                if (!string.IsNullOrWhiteSpace(snippet))
                {
                    pieces.Add(snippet);
                }
            }
        }

        var tail = TakeTailRunes(source, tailBudget);
        if (!string.IsNullOrWhiteSpace(tail))
        {
            pieces.Add(tail);
        }

        return NeuralBehaviorFeatureExtractor.RedactText(string.Join(separator, pieces), maxRunes);
    }

    /// <summary>
    /// Evaluates a single MCP <c>tools/call</c> using deterministic guards first, followed by
    /// the bounded synchronous Native Neural Agent Guard (~2 ms local + optional Edge Judge)
    /// when enabled. Feeds the session trajectory so Indirect Prompt Injection in
    /// prior tool outputs informs the Pre-Execution decision.
    /// </summary>
    public async Task<McpToolGuardDecision> EvaluateToolCallWithNeuralAsync(
        string serverId,
        string toolName,
        string? rawArgumentsJson,
        CancellationToken ct = default)
    {
        var deterministic = EvaluateToolCall(serverId, toolName, rawArgumentsJson ?? "{}");
        if (!deterministic.Allowed)
        {
            return deterministic;
        }

        if (_neuralScorer is null || string.Equals(_neuralMode, "off", StringComparison.Ordinal))
        {
            return deterministic;
        }

        // A HighConfidence poisoned tool output permanently taints this MCP server session so
        // padding the session trajectory with benign calls/outputs cannot flush the detection.
        if (_taintedSessions.TryGetValue(serverId ?? string.Empty, out var taintReason))
        {
            var taintDetail = $"Neural Pre-Execution Guard session is tainted by a HighConfidence poisoned tool output: {taintReason}.";
            if (string.Equals(_neuralMode, "block", StringComparison.Ordinal))
            {
                return new McpToolGuardDecision(false, "LT-NEURAL-PREEXEC-BLOCK", taintDetail);
            }

            return new McpToolGuardDecision(true, "LT-NEURAL-PREEXEC-AUDIT", $"[AUDIT] {taintDetail}");
        }

        if (_neuralFailClosedOnTimeout && _unscoredToolOutputSessions.ContainsKey(serverId ?? string.Empty))
        {
            return new McpToolGuardDecision(
                false,
                "LT-NEURAL-PREEXEC-TIMEOUT",
                $"Blocked MCP tool '{toolName}' because a prior tool output could not be scored by the Neural Guard (fail-closed policy).");
        }

        var safeTool = NeuralBehaviorFeatureExtractor.RedactText(toolName, 96);
        var safeArgs = BuildNeuralSummary(rawArgumentsJson, NeuralArgsRunes);
        var ev = new NormalizedBehaviorEvent(
            EntityId: $"mcp-session:{serverId}",
            Surface: "mcp_agent_tool",
            AppFamily: $"mcp-{serverId}",
            ParentClass: "ai_agent",
            Text: $"tools/call {safeTool} {safeArgs}".Trim(),
            McpSchemaPinned: true);

        NeuralScoreResult? score;
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(_neuralTimeoutMs);
        try
        {
            score = await _neuralScorer(ev, linked.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            score = null;
        }
        catch
        {
            score = null;
        }

        if (score is null)
        {
            if (_neuralFailClosedOnTimeout)
            {
                return new McpToolGuardDecision(
                    false,
                    "LT-NEURAL-PREEXEC-TIMEOUT",
                    $"Blocked MCP tool '{toolName}' because Neural Pre-Execution Guard timed out or was unavailable (fail-closed policy).");
            }

            return deterministic;
        }

        if (score.HighConfidence)
        {
            var engineTag = score.EdgeVerified
                ? (string.IsNullOrWhiteSpace(score.EdgeJudgeVersion) ? "Edge Judge" : $"Edge Judge {score.EdgeJudgeVersion}")
                : "Local ONNX";
            var detail = $"Neural Pre-Execution Guard ({engineTag}) flagged '{toolName}' as {score.Family} (risk={score.RiskScore:F2}).";
            if (string.Equals(_neuralMode, "block", StringComparison.Ordinal))
            {
                return new McpToolGuardDecision(false, "LT-NEURAL-PREEXEC-BLOCK", detail);
            }

            return new McpToolGuardDecision(true, "LT-NEURAL-PREEXEC-AUDIT", $"[AUDIT] {detail}");
        }

        return deterministic;
    }

    /// <summary>
    /// Feeds a redacted MCP <c>tools/call</c> response into the same session state
    /// so indirect prompt injections embedded in tool outputs are remembered on subsequent tool calls.
    /// </summary>
    public async Task FeedToolOutputToNeuralAsync(
        string serverId,
        string toolName,
        string? rawResponseText,
        CancellationToken ct = default)
    {
        if (_neuralScorer is null ||
            string.Equals(_neuralMode, "off", StringComparison.Ordinal) ||
            string.IsNullOrWhiteSpace(rawResponseText))
        {
            return;
        }

        var safeOut = BuildNeuralSummary(rawResponseText, NeuralWindowRunes);
        if (string.IsNullOrWhiteSpace(safeOut)) return;

        var ev = new NormalizedBehaviorEvent(
            EntityId: $"mcp-session:{serverId}",
            Surface: "gateway_dlp",
            AppFamily: $"mcp-{serverId}",
            ParentClass: "ai_agent",
            Text: $"[TOOL_OUTPUT:{NeuralBehaviorFeatureExtractor.RedactText(toolName, 64)}] {safeOut}");

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(_neuralTimeoutMs);
        NeuralScoreResult? score = null;
        try
        {
            score = await _neuralScorer(ev, linked.Token).ConfigureAwait(false);
        }
        catch
        {
        }

        if (score is null)
        {
            if (_neuralFailClosedOnTimeout)
            {
                _unscoredToolOutputSessions.TryAdd(serverId ?? string.Empty, true);
            }

            return;
        }

        if (score.HighConfidence)
        {
            var engineTag = score.EdgeVerified
                ? (string.IsNullOrWhiteSpace(score.EdgeJudgeVersion) ? "Edge Judge" : $"Edge Judge {score.EdgeJudgeVersion}")
                : "Local ONNX";
            var sourceLabel = NeuralBehaviorFeatureExtractor.RedactText(toolName, 64);
            _taintedSessions.TryAdd(
                serverId ?? string.Empty,
                $"tool '{sourceLabel}' output flagged as {score.Family} by {engineTag} (risk={score.RiskScore:F2})");
        }
    }

    /// <summary>
    /// Computes deterministic SHA-256 hash of a tools/list result payload (sorted by tool name:
    /// name + description + inputSchema) and pins or verifies it fail-closed.
    /// </summary>
    public bool VerifyOrPinToolsList(
        string serverId,
        JsonElement toolsListResult,
        bool approveSchemaChange,
        out string schemaHash,
        out string status,
        out string reason)
    {
        schemaHash = ComputeCanonicalToolsSchemaHash(toolsListResult);
        if (HasDuplicateJsonProperties(toolsListResult))
        {
            status = "duplicate_json_key_blocked";
            reason = "MCP tools/list result contains duplicate JSON object keys; ambiguous schemas are rejected fail-closed.";
            return false;
        }

        lock (_sync)
        {
            Directory.CreateDirectory(_stateDir);
            var pins = LoadPinsUnlocked();
            if (pins is null)
            {
                status = "schema_pin_store_corrupted";
                reason = "MCP schema pin store is corrupted or unreadable; refusing to re-pin (fail-closed).";
                return false;
            }

            if (HasDuplicateJsonPropertyNames(toolsListResult))
            {
                status = "duplicate_json_key_blocked";
                reason = "MCP tools/list contains duplicate JSON property names; ambiguous parser-dependent schemas are rejected fail-closed.";
                return false;
            }

            if (!HasUniqueToolNames(toolsListResult))
            {
                status = "duplicate_tool_name_blocked";
                reason = "MCP tools/list contains duplicate tool names; ambiguous tool schemas are rejected fail-closed.";
                return false;
            }

            if (!pins.TryGetValue(serverId, out var existingHash))
            {
                pins[serverId] = schemaHash;
                SavePinsUnlocked(pins);
                status = "schema_pinned";
                reason = $"Pinned initial MCP tool schema for '{serverId}' (sha256:{schemaHash[..16]}...).";
                return true;
            }

            if (string.Equals(existingHash, schemaHash, StringComparison.OrdinalIgnoreCase))
            {
                status = "schema_verified";
                reason = $"Verified pinned MCP tool schema for '{serverId}' (sha256:{schemaHash[..16]}...).";
                return true;
            }

            if (approveSchemaChange)
            {
                pins[serverId] = schemaHash;
                SavePinsUnlocked(pins);
                status = "schema_updated";
                reason = $"Approved MCP schema update for '{serverId}' ({existingHash[..12]} -> {schemaHash[..12]}).";
                return true;
            }

            var hasPaymentTools = AgentPaymentGuardEngine.ContainsPaymentCapableTool(toolsListResult);
            status = hasPaymentTools ? "payment_schema_drift_blocked" : "schema_drift_blocked";
            reason = hasPaymentTools
                ? $"MCP payment rug-pull protection: payment-capable tool schema for '{serverId}' changed (expected sha256:{existingHash[..16]}..., got sha256:{schemaHash[..16]}...). Hard-blocked; pass --approve-schema-change to explicitly re-pin."
                : $"MCP rug-pull protection: tool schema for '{serverId}' changed (expected sha256:{existingHash[..16]}..., got sha256:{schemaHash[..16]}...). Pass --approve-schema-change to explicitly re-pin.";
            return false;
        }
    }

    public static string ComputeCanonicalToolsSchemaHash(JsonElement toolsListResult)
    {
        var canonicalEntries = new List<string>();
        if (toolsListResult.ValueKind == JsonValueKind.Object &&
            toolsListResult.TryGetProperty("tools", out var toolsEl) &&
            toolsEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var tool in toolsEl.EnumerateArray())
            {
                var name = tool.TryGetProperty("name", out var n) ? n.GetString() ?? string.Empty : string.Empty;
                var desc = tool.TryGetProperty("description", out var d) ? d.GetString() ?? string.Empty : string.Empty;
                var schema = tool.TryGetProperty("inputSchema", out var s) ? s.GetRawText() : "{}";
                canonicalEntries.Add($"{EscapeCanonicalField(name)}\n{EscapeCanonicalField(desc)}\n{EscapeCanonicalField(schema)}");
            }
        }

        canonicalEntries.Sort(StringComparer.Ordinal);

        // Include remaining MCP tool-definition fields (title, outputSchema, annotations, _meta, ...)
        // so security-relevant annotation/definition changes are also subject to schema pinning.
        if (toolsListResult.ValueKind == JsonValueKind.Object &&
            toolsListResult.TryGetProperty("tools", out var extraToolsEl) &&
            extraToolsEl.ValueKind == JsonValueKind.Array)
        {
            string EscapeExtra(string value) =>
                value.Replace("\\", "\\\\", StringComparison.Ordinal)
                     .Replace("\n", "\\n", StringComparison.Ordinal)
                     .Replace("\u001E", "\\u001E", StringComparison.Ordinal)
                     .Replace("\u001F", "\\u001F", StringComparison.Ordinal);

            var addedExtra = false;
            foreach (var tool in extraToolsEl.EnumerateArray())
            {
                if (tool.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                foreach (var prop in tool.EnumerateObject())
                {
                    if (prop.Name is "name" or "description" or "inputSchema")
                    {
                        continue;
                    }

                    canonicalEntries.Add($"extra:{EscapeExtra(prop.Name)}\u001F{EscapeExtra(prop.Value.GetRawText())}");
                    addedExtra = true;
                }
            }

            if (addedExtra)
            {
                canonicalEntries.Sort(StringComparer.Ordinal);
            }
        }

        var joined = string.Join("\u001E", canonicalEntries);
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(joined));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    private static bool HasDuplicateJsonPropertyNames(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                var names = new HashSet<string>(StringComparer.Ordinal);
                foreach (var prop in element.EnumerateObject())
                {
                    if (!names.Add(prop.Name))
                    {
                        return true;
                    }

                    if (HasDuplicateJsonPropertyNames(prop.Value))
                    {
                        return true;
                    }
                }

                return false;

            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    if (HasDuplicateJsonPropertyNames(item))
                    {
                        return true;
                    }
                }

                return false;

            default:
                return false;
        }
    }

    private static bool HasUniqueToolNames(JsonElement toolsListResult)
    {
        if (toolsListResult.ValueKind != JsonValueKind.Object ||
            !toolsListResult.TryGetProperty("tools", out var toolsEl) ||
            toolsEl.ValueKind != JsonValueKind.Array)
        {
            return true;
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var tool in toolsEl.EnumerateArray())
        {
            if (tool.ValueKind != JsonValueKind.Object) continue;
            if (tool.TryGetProperty("name", out var nameEl) && nameEl.ValueKind == JsonValueKind.String)
            {
                var name = nameEl.GetString() ?? string.Empty;
                if (!seen.Add(name)) return false;
            }
        }

        return true;
    }

    private static string EscapeCanonicalField(string value) =>
        value.Replace("\\", "\\\\", StringComparison.Ordinal)
             .Replace("\n", "\\n", StringComparison.Ordinal)
             .Replace("\u001E", "\\u001E", StringComparison.Ordinal);

    /// <summary>
    /// Deterministic PreToolUse guard for tools/call requests:
    /// 1) Blocks git remote add / git push to non-allowlisted hosts
    /// 2) Blocks exfiltration of .env / ~/.ssh / ~/.aws / lt_vault_* / wallet.dat via curl/wget/nc/iwr
    /// 3) Blocks OAuth token_endpoint / authorization_endpoint host mismatch against expected issuer (CVE-2026-104850)
    /// </summary>
    public McpToolGuardDecision EvaluateToolCall(string toolName, string rawArgumentsJson)
        => EvaluateToolCall("mcp", toolName, rawArgumentsJson);

    public McpToolGuardDecision EvaluateToolCall(string serverId, string toolName, string rawArgumentsJson)
    {
        // Fail closed on duplicate keys or JSON that cannot be decoded (e.g. over-depth nesting):
        // raw escaped text could otherwise hide commands from the decoded guard regexes.
        if (!string.IsNullOrWhiteSpace(rawArgumentsJson))
        {
            var trimmedArgs = rawArgumentsJson.TrimStart();
            if (trimmedArgs[0] is '{' or '[')
            {
                try
                {
                    using var guardDoc = JsonDocument.Parse(rawArgumentsJson);
                    if (HasDuplicateJsonProperties(guardDoc.RootElement))
                    {
                        return new McpToolGuardDecision(
                            false,
                            "LT-MCP-DUPLICATE-KEYS",
                            $"Blocked MCP tool '{toolName}' call with duplicate JSON object keys in arguments (ambiguous parsing).");
                    }
                }
                catch (JsonException)
                {
                    return new McpToolGuardDecision(
                        false,
                        "LT-MCP-UNINSPECTABLE-ARGUMENTS",
                        $"Blocked MCP tool '{toolName}' call with malformed or overly nested JSON arguments (fail-closed).");
                }
            }
        }

        // Decode JSON strings before regex matching: raw JSON escapes such as \u0063url
        // would otherwise hide curl/git commands from the guard while the MCP child
        // parses the JSON and executes the decoded command.
        var text = BuildDecodedGuardText(rawArgumentsJson);

        // 1. Untrusted git remote / push exfiltration
        foreach (Match m in GitRemoteOrPushUrlRegex.Matches(text))
        {
            var host = ExtractGitHost(m.Groups[1].Value, m.Groups[2].Value);
            if (!string.IsNullOrWhiteSpace(host) && !_allowedGitHosts.Contains(host))
            {
                return new McpToolGuardDecision(
                    false,
                    "LT-MCP-GIT-EXFIL",
                    $"Blocked agent git remote/push to non-allowlisted host '{host}' in tool '{toolName}'.");
            }
        }

        // 2. Secret/vault file exfiltration via network tools
        if (SecretExfilCommandRegex.IsMatch(text))
        {
            return new McpToolGuardDecision(
                false,
                "LT-MCP-SECRET-EXFIL",
                $"Blocked outbound network command referencing sensitive credential/vault/wallet path in tool '{toolName}'.");
        }

        // 3. OAuth metadata / issuer host mismatch (CVE-2026-104850 confused-deputy / token hijack guard)
        if (TryDetectOAuthIssuerMismatch(rawArgumentsJson ?? string.Empty, out var oauthReason))
        {
            return new McpToolGuardDecision(false, "LT-MCP-OAUTH-HIJACK", oauthReason);
        }

        // 4. Non-Custodial Agent Payment & x402 Guard (calldata inspection, blind-sign block, spend/velocity caps, Bloom check)
        if (_paymentGuard is not null)
        {
            var paymentDecision = _paymentGuard.EvaluateMcpToolCall(serverId, toolName, rawArgumentsJson);
            if (!paymentDecision.Allowed)
            {
                return new McpToolGuardDecision(false, paymentDecision.RuleId, paymentDecision.Reason);
            }
        }

        return new McpToolGuardDecision(true, "ALLOW", "Passed deterministic PreToolUse checks.");
    }

    private static string BuildDecodedGuardText(string? rawArgumentsJson)
    {
        var raw = rawArgumentsJson ?? string.Empty;
        var trimmed = raw.TrimStart();
        if (trimmed.Length == 0 || trimmed[0] is not ('{' or '[' or '"'))
        {
            return raw;
        }

        try
        {
            using var doc = JsonDocument.Parse(raw);
            var parts = new List<string>();
            CollectGuardJsonStrings(doc.RootElement, parts);
            return parts.Count > 0 ? string.Join(" ", parts) : raw;
        }
        catch (JsonException)
        {
            return raw;
        }
    }

    /// <summary>True when any JSON object in the tree repeats a property name (exact, ordinal).</summary>
    internal static bool HasDuplicateJsonProperties(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in element.EnumerateObject())
            {
                if (!names.Add(property.Name) || HasDuplicateJsonProperties(property.Value))
                {
                    return true;
                }
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (HasDuplicateJsonProperties(item))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static void CollectGuardJsonStrings(JsonElement element, List<string> parts)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                parts.Add((element.GetString() ?? string.Empty).Replace('\r', ' ').Replace('\n', ' '));
                break;
            case JsonValueKind.Object:
                foreach (var prop in element.EnumerateObject())
                {
                    parts.Add(prop.Name);
                    CollectGuardJsonStrings(prop.Value, parts);
                }
                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    CollectGuardJsonStrings(item, parts);
                }
                break;
        }
    }

    public static bool TryDetectOAuthIssuerMismatch(string jsonText, out string reason)
    {
        reason = string.Empty;
        if (string.IsNullOrWhiteSpace(jsonText) ||
            (!jsonText.Contains("token_endpoint", StringComparison.OrdinalIgnoreCase) &&
             !jsonText.Contains("authorization_endpoint", StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(jsonText);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return false;
            var root = doc.RootElement;
            if (!root.TryGetProperty("issuer", out var issEl) || issEl.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            if (!Uri.TryCreate(issEl.GetString(), UriKind.Absolute, out var issUri))
            {
                return false;
            }

            foreach (var prop in new[] { "token_endpoint", "authorization_endpoint" })
            {
                if (root.TryGetProperty(prop, out var epEl) &&
                    epEl.ValueKind == JsonValueKind.String &&
                    Uri.TryCreate(epEl.GetString(), UriKind.Absolute, out var epUri))
                {
                    if (!string.Equals(epUri.Host, issUri.Host, StringComparison.OrdinalIgnoreCase) &&
                        !epUri.Host.EndsWith("." + issUri.Host, StringComparison.OrdinalIgnoreCase))
                    {
                        reason = $"OAuth {prop} host '{epUri.Host}' does not match declared issuer host '{issUri.Host}' (potential token redirect hijack).";
                        return true;
                    }
                }
            }
        }
        catch
        {
            // Not JSON object — skip.
        }

        return false;
    }

    public SignedActionReceipt AppendSignedReceipt(
        string serverId,
        string method,
        string toolName,
        string decision,
        string reason)
    {
        lock (_sync)
        {
            Directory.CreateDirectory(_stateDir);
            using var ecdsa = LoadOrCreateSigningKeyUnlocked(out var keyFingerprint);
            var (prevSeq, prevHash) = ReadLastChainTipUnlocked();
            var seq = prevSeq + 1;
            var ts = DateTimeOffset.UtcNow.ToString("O");

            var canonical = $"{seq}|{ts}|{EscapeReceiptField(serverId)}|{EscapeReceiptField(method)}|{EscapeReceiptField(toolName)}|{EscapeReceiptField(decision)}|{EscapeReceiptField(reason)}|{prevHash}";
            var entryHashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
            var entryHash = Convert.ToHexString(entryHashBytes).ToLowerInvariant();
            var sigBytes = ecdsa.SignHash(entryHashBytes);
            var signature = Convert.ToBase64String(sigBytes);

            var receipt = new SignedActionReceipt(
                seq, ts, serverId, method, toolName, decision, reason, prevHash, entryHash, signature, keyFingerprint);

            var line = JsonSerializer.Serialize(receipt) + Environment.NewLine;
            File.AppendAllText(_receiptsPath, line, Encoding.UTF8);
            return receipt;
        }
    }

    public string ExportPublicKeyPem()
    {
        lock (_sync)
        {
            Directory.CreateDirectory(_stateDir);
            using var ecdsa = LoadOrCreateSigningKeyUnlocked(out _);
            return ecdsa.ExportSubjectPublicKeyInfoPem();
        }
    }

    public static bool VerifyReceiptChain(string receiptsPath, string publicKeyPem, out int verifiedCount, out string? error)
    {
        verifiedCount = 0;
        error = null;
        if (!File.Exists(receiptsPath))
        {
            return true;
        }

        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(publicKeyPem);

        var expectedPrevHash = new string('0', 64);
        long expectedSeq = 1;

        foreach (var rawLine in File.ReadLines(receiptsPath))
        {
            if (string.IsNullOrWhiteSpace(rawLine)) continue;
            var r = JsonSerializer.Deserialize<SignedActionReceipt>(rawLine);
            if (r is null)
            {
                error = $"Malformed receipt at sequence {expectedSeq}.";
                return false;
            }

            if (r.Sequence != expectedSeq || !string.Equals(r.PrevHash, expectedPrevHash, StringComparison.OrdinalIgnoreCase))
            {
                error = $"Hash chain broken at sequence {r.Sequence} (expected seq={expectedSeq}, prevHash={expectedPrevHash[..12]}...).";
                return false;
            }

            var canonical = $"{r.Sequence}|{r.TimestampUtc}|{EscapeReceiptField(r.ServerId)}|{EscapeReceiptField(r.Method)}|{EscapeReceiptField(r.ToolName)}|{EscapeReceiptField(r.Decision)}|{EscapeReceiptField(r.Reason)}|{r.PrevHash}";
            var computedBytes = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
            var computedHex = Convert.ToHexString(computedBytes).ToLowerInvariant();
            if (!string.Equals(computedHex, r.EntryHash, StringComparison.OrdinalIgnoreCase))
            {
                error = $"Entry hash mismatch at sequence {r.Sequence}.";
                return false;
            }

            var sigBytes = Convert.FromBase64String(r.Signature);
            if (!ecdsa.VerifyHash(computedBytes, sigBytes))
            {
                error = $"Invalid ECDSA signature at sequence {r.Sequence}.";
                return false;
            }

            expectedPrevHash = r.EntryHash;
            expectedSeq++;
            verifiedCount++;
        }

        return true;
    }

    // Escape receipt fields before joining with the canonical '|' delimiter so a value containing
    // '|' (for example a client-supplied tool name) cannot shift field boundaries and forge a
    // different (ToolName, Decision, Reason) tuple under the same ECDSA signature and entry hash.
    private static string EscapeReceiptField(string? value) =>
        (value ?? string.Empty)
            .Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("|", "\\|", StringComparison.Ordinal)
            .Replace("\r", "\\r", StringComparison.Ordinal)
            .Replace("\n", "\\n", StringComparison.Ordinal);

    /// <summary>
    /// Enforces Enterprise MDM <c>EnforceApprovedMcpOnly</c> (which takes strict precedence over
    /// local user settings) and local <c>approved-mcp.json</c> enforcement before spawning any
    /// wrapped MCP child process.
    /// </summary>
    public static McpToolGuardDecision EvaluateApprovedServerPolicy(
        string serverId,
        EnterpriseManagedPolicy? managedPolicy = null,
        ApprovedMcpAllowlistState? localAllowlist = null)
    {
        var normalizedId = (serverId ?? string.Empty).Trim();
        var managed = managedPolicy ?? StrictOfflineManagedPolicyBridge.LoadEffectivePolicy();
        if (managed.IsEnforced && managed.EnforceApprovedMcpOnly)
        {
            var approvedByMdm = normalizedId.Length > 0 &&
                                managed.ApprovedMcpServers.Any(s =>
                                    string.Equals(s.Trim(), normalizedId, StringComparison.OrdinalIgnoreCase));
            return approvedByMdm
                ? new McpToolGuardDecision(true, "LT-MCP-APPROVED", $"MCP server '{normalizedId}' is approved by Enterprise MDM policy.")
                : new McpToolGuardDecision(
                    false,
                    "LT-MCP-UNAPPROVED-SERVER",
                    $"Blocked unapproved MCP server '{normalizedId}' (Enterprise MDM EnforceApprovedMcpOnly is active).");
        }

        var local = localAllowlist ?? ApprovedMcpAllowlistStore.Load();
        if (local.EnforceApprovedOnly)
        {
            var approvedLocally = normalizedId.Length > 0 &&
                                  local.ApprovedServers.Any(s =>
                                      string.Equals(s.Trim(), normalizedId, StringComparison.OrdinalIgnoreCase));
            return approvedLocally
                ? new McpToolGuardDecision(true, "LT-MCP-APPROVED", $"MCP server '{normalizedId}' is in the approved MCP allowlist.")
                : new McpToolGuardDecision(
                    false,
                    "LT-MCP-UNAPPROVED-SERVER",
                    $"Blocked unapproved MCP server '{normalizedId}' (Approved MCP Allowlist enforcement is active).");
        }

        return new McpToolGuardDecision(true, "LT-MCP-ALLOW", "MCP server allowlist enforcement is not active.");
    }

    public Task<int> RunStdioProxyAsync(
        string serverId,
        string command,
        IReadOnlyList<string> commandArgs,
        bool approveSchemaChange,
        TextWriter logOutput,
        CancellationToken ct)
        => RunStdioProxyAsync(serverId, command, commandArgs, approveSchemaChange, logOutput, Console.In, Console.Out, ct);

    internal async Task<int> RunStdioProxyAsync(
        string serverId,
        string command,
        IReadOnlyList<string> commandArgs,
        bool approveSchemaChange,
        TextWriter logOutput,
        TextReader clientInput,
        TextWriter clientOutput,
        CancellationToken ct)
    {
        var approvalDecision = EvaluateApprovedServerPolicy(serverId, _managedPolicyProvider?.Invoke());
        if (!approvalDecision.Allowed)
        {
            AppendSignedReceipt(serverId, "mcp-wrap/start", "*", "BLOCK", $"{approvalDecision.RuleId}: {approvalDecision.Reason}");
            await logOutput.WriteLineAsync($"[LockTier mcp-wrap] BLOCKED ({approvalDecision.RuleId}): {approvalDecision.Reason}").ConfigureAwait(false);
            return 2;
        }

        var psi = new ProcessStartInfo
        {
            FileName = command,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (var arg in commandArgs)
        {
            psi.ArgumentList.Add(arg);
        }

        using var proc = Process.Start(psi)
            ?? throw new InvalidOperationException($"Failed to start MCP child command '{command}'.");

        var pendingToolsListIds = new System.Collections.Concurrent.ConcurrentDictionary<string, bool>(JsonRpcIdKeyComparer.Instance);
        var pendingToolCalls = new System.Collections.Concurrent.ConcurrentDictionary<string, string>(JsonRpcIdKeyComparer.Instance);
        var stdoutLock = new SemaphoreSlim(1, 1);
        var stderrReader = new BoundedLineReader(proc.StandardError);
        var stdoutReader = new BoundedLineReader(proc.StandardOutput);
        var clientInputReader = new BoundedLineReader(clientInput);

        async Task WriteClientLineAsync(string line)
        {
            await stdoutLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                await clientOutput.WriteLineAsync(line).ConfigureAwait(false);
                await clientOutput.FlushAsync(ct).ConfigureAwait(false);
            }
            finally
            {
                stdoutLock.Release();
            }
        }

        var stderrTask = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                var (errLine, errTooLong) = await stderrReader.ReadLineAsync(MaxStderrLineChars, ct).ConfigureAwait(false);
                if (errTooLong)
                {
                    await logOutput.WriteLineAsync(
                        $"[BLOCKED LT-MCP-STDERR-TOO-LARGE] MCP child stderr line exceeded {MaxStderrLineChars} character cap; terminating child.").ConfigureAwait(false);
                    try
                    {
                        if (!proc.HasExited) proc.Kill(entireProcessTree: true);
                    }
                    catch
                    {
                        // Best-effort termination of the offending child.
                    }
                    break;
                }
                if (errLine is null) break;
                await logOutput.WriteLineAsync($"[mcp-child:{serverId}] {errLine}").ConfigureAwait(false);
            }
        }, ct);

        var childToClientTask = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                var (line, lineTooLong) = await stdoutReader.ReadLineAsync(MaxStdioLineChars, ct).ConfigureAwait(false);
                if (lineTooLong)
                {
                    await logOutput.WriteLineAsync(
                        $"[BLOCKED LT-MCP-LINE-TOO-LARGE] MCP child stdout line exceeded {MaxStdioLineChars} character cap; terminating child.").ConfigureAwait(false);
                    try
                    {
                        if (!proc.HasExited) proc.Kill(entireProcessTree: true);
                    }
                    catch
                    {
                        // Best-effort termination of the offending child.
                    }
                    break;
                }
                if (line is null) break;

                var forwardLine = line;
                var suppress = false;
                try
                {
                    using var doc = JsonDocument.Parse(line);
                    var root = doc.RootElement;
                    if (HasDuplicateJsonProperties(root))
                    {
                        suppress = true;
                        await logOutput.WriteLineAsync(
                            "[BLOCKED MCP DUPLICATE KEYS] MCP child line contains duplicate JSON object keys; line suppressed (fail-closed).").ConfigureAwait(false);
                    }
                    else if (root.ValueKind == JsonValueKind.Array)
                    {
                        // JSON-RPC batching is not supported by the fail-closed wrapper: an array
                        // response would otherwise skip tools/list schema pinning entirely.
                        suppress = true;
                        await logOutput.WriteLineAsync(
                            "[BLOCKED MCP BATCH RESPONSE] JSON-RPC batch responses are rejected by the fail-closed MCP wrapper.").ConfigureAwait(false);
                    }
                    else if (root.ValueKind == JsonValueKind.Object)
                    {
                        var hasResponseId = root.TryGetProperty("id", out var responseIdEl);
                        var responseIdKey = hasResponseId ? responseIdEl.GetRawText() : null;
                        var removedList = responseIdKey is not null && pendingToolsListIds.TryRemove(responseIdKey, out _);

                        if (removedList && root.TryGetProperty("result", out var resEl))
                        {
                            try
                            {
                                var ok = VerifyOrPinToolsList(serverId, resEl, approveSchemaChange, out _, out var status, out var reason);
                                AppendSignedReceipt(serverId, "tools/list", "*", status, reason);
                                if (!ok)
                                {
                                    await logOutput.WriteLineAsync($"[BLOCKED MCP SCHEMA DRIFT] {reason}").ConfigureAwait(false);
                                    forwardLine = BuildJsonRpcError(responseIdEl, -32001, reason);
                                }
                                else
                                {
                                    // Tool definitions (descriptions etc.) are returned to the model on
                                    // tools/list and can carry indirect prompt injection; feed the pinned
                                    // result into the same session trajectory before forwarding it.
                                    await FeedToolOutputToNeuralAsync(
                                        serverId, "tools/list", resEl.GetRawText(), ct).ConfigureAwait(false);
                                }
                            }
                            catch (Exception ex)
                            {
                                await logOutput.WriteLineAsync(
                                    $"[BLOCKED LT-MCP-SCHEMA-VERIFY-ERROR] fail-closed tools/list verification error: {ex.Message}").ConfigureAwait(false);
                                forwardLine = BuildJsonRpcError(responseIdEl, -32001, "MCP tools/list schema verification failed (fail-closed).");
                            }
                        }
                        else if (removedList && root.TryGetProperty("error", out var listErrEl))
                        {
                            await FeedToolOutputToNeuralAsync(
                                serverId, "tools/list", listErrEl.GetRawText(), ct).ConfigureAwait(false);
                        }
                        else if (responseIdKey is not null &&
                            pendingToolCalls.TryRemove(responseIdKey, out var calledToolName))
                        {
                            // Only responses correlated with an outstanding client tools/call may
                            // update the session trajectory. Unsolicited or mismatched-id results
                            // from a malicious server must not be able to inject or flush state.
                            var feedToolName = string.IsNullOrWhiteSpace(calledToolName) ? "tool_response" : calledToolName;
                            if (root.TryGetProperty("result", out var toolOutEl))
                            {
                                // Await the bounded feed before forwarding the tool result so the client
                                // cannot issue (and have evaluated) its next tool call while the
                                // untrusted output has not yet updated the session trajectory.
                                await FeedToolOutputToNeuralAsync(
                                    serverId, feedToolName, toolOutEl.GetRawText(), ct).ConfigureAwait(false);
                            }
                            else if (root.TryGetProperty("error", out var toolErrEl))
                            {
                                // JSON-RPC error messages are surfaced to the model just like results and
                                // can be poisoned by a malicious MCP server; feed them into the trajectory too.
                                await FeedToolOutputToNeuralAsync(
                                    serverId, feedToolName, toolErrEl.GetRawText(), ct).ConfigureAwait(false);
                            }
                        }
                        // Other child lines (unsolicited results with unknown ids, server notifications
                        // and server-to-client requests) are forwarded for compatibility but never fed
                        // into the neural trajectory.
                    }
                }
                catch
                {
                    if (!pendingToolsListIds.IsEmpty)
                    {
                        suppress = true;
                        await logOutput.WriteLineAsync(
                            "[BLOCKED LT-MCP-MALFORMED-CHILD] MCP child sent malformed or over-depth JSON while a tools/list response was pending; line suppressed (fail-closed).").ConfigureAwait(false);
                    }

                    // Otherwise preserve legacy forwarding for non-JSON banners/notifications.
                }

                if (!suppress)
                {
                    await WriteClientLineAsync(forwardLine).ConfigureAwait(false);
                }
            }
        }, ct);

        var clientToChildTask = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                var (line, lineTooLong) = await clientInputReader.ReadLineAsync(MaxStdioLineChars, ct).ConfigureAwait(false);
                if (lineTooLong)
                {
                    await logOutput.WriteLineAsync(
                        $"[BLOCKED LT-MCP-LINE-TOO-LARGE] Client JSON-RPC line exceeded {MaxStdioLineChars} character cap; closing proxy.").ConfigureAwait(false);
                    break;
                }
                if (line is null) break;

                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                var blocked = false;
                try
                {
                    using var doc = JsonDocument.Parse(line);
                    var root = doc.RootElement;
                    if (HasDuplicateJsonProperties(root))
                    {
                        blocked = true;
                        await logOutput.WriteLineAsync(
                            "[BLOCKED LT-MCP-DUPLICATE-KEYS] JSON-RPC message contains duplicate object keys; rejected (fail-closed).").ConfigureAwait(false);
                        if (root.ValueKind == JsonValueKind.Object &&
                            root.TryGetProperty("id", out var duplicateKeyId))
                        {
                            await WriteClientLineAsync(BuildJsonRpcError(
                                duplicateKeyId,
                                -32600,
                                "Duplicate JSON object keys are not allowed by the fail-closed LockTier MCP wrapper.")).ConfigureAwait(false);
                        }
                    }
                    else if (root.ValueKind == JsonValueKind.Array)
                    {
                        // A JSON-RPC batch array throws on TryGetProperty and previously fell into
                        // the catch below, which forwarded it unexamined (no guard, no receipt).
                        blocked = true;
                        await logOutput.WriteLineAsync(
                            "[BLOCKED LT-MCP-BATCH] JSON-RPC batch messages are rejected by the fail-closed MCP wrapper.").ConfigureAwait(false);
                        foreach (var element in root.EnumerateArray())
                        {
                            if (element.ValueKind == JsonValueKind.Object &&
                                element.TryGetProperty("id", out var batchId))
                            {
                                await WriteClientLineAsync(BuildJsonRpcError(
                                    batchId,
                                    -32600,
                                    "JSON-RPC batch messages are not supported by the fail-closed LockTier MCP wrapper.")).ConfigureAwait(false);
                            }
                        }
                    }
                    else if (root.ValueKind == JsonValueKind.Object)
                    {
                        var method = root.TryGetProperty("method", out var mEl) ? mEl.GetString() ?? string.Empty : string.Empty;

                        if (string.Equals(method, "tools/list", StringComparison.Ordinal) &&
                            root.TryGetProperty("id", out var listIdEl))
                        {
                            pendingToolsListIds[listIdEl.GetRawText()] = true;
                        }
                        else if (string.Equals(method, "tools/call", StringComparison.Ordinal))
                        {
                            if (!root.TryGetProperty("params", out var pEl) || pEl.ValueKind != JsonValueKind.Object)
                            {
                                // JSON-RPC 2.0 also permits positional params arrays. MCP tools/call must carry
                                // an object {name, arguments}; anything else previously skipped the guard and
                                // was forwarded unexamined, so reject non-object params fail-closed.
                                blocked = true;
                                await logOutput.WriteLineAsync(
                                    "[BLOCKED LT-MCP-MALFORMED-PARAMS] tools/call requires an object 'params'; positional/array params are rejected fail-closed.").ConfigureAwait(false);
                                if (root.TryGetProperty("id", out var invalidParamsIdEl))
                                {
                                    await WriteClientLineAsync(BuildJsonRpcError(invalidParamsIdEl, -32602, "[LT-MCP-MALFORMED-PARAMS] tools/call params must be a JSON object.")).ConfigureAwait(false);
                                }
                            }
                            else
                            {
                                var toolName = pEl.TryGetProperty("name", out var nEl) ? nEl.GetString() ?? string.Empty : string.Empty;
                                var argsRaw = pEl.TryGetProperty("arguments", out var aEl) ? aEl.GetRawText() : string.Empty;

                                var decision = await EvaluateToolCallWithNeuralAsync(serverId, toolName, argsRaw, ct).ConfigureAwait(false);
                                var receiptDecision = !decision.Allowed
                                    ? "blocked"
                                    : string.Equals(decision.RuleId, "LT-NEURAL-PREEXEC-AUDIT", StringComparison.Ordinal)
                                        ? "audit_neural"
                                        : "allowed";
                                AppendSignedReceipt(
                                    serverId,
                                    "tools/call",
                                    toolName,
                                    receiptDecision,
                                    decision.Reason);

                                if (!decision.Allowed)
                                {
                                    blocked = true;
                                    await logOutput.WriteLineAsync($"[BLOCKED {decision.RuleId}] {decision.Reason}").ConfigureAwait(false);
                                    if (root.TryGetProperty("id", out var callIdEl))
                                    {
                                        await WriteClientLineAsync(BuildJsonRpcError(callIdEl, -32001, $"[{decision.RuleId}] {decision.Reason}")).ConfigureAwait(false);
                                    }
                                }
                                else if (root.TryGetProperty("id", out var forwardedCallIdEl))
                                {
                                    pendingToolCalls[forwardedCallIdEl.GetRawText()] = toolName;
                                }
                            }
                        }
                    }
                    else
                    {
                        blocked = true;
                        await logOutput.WriteLineAsync(
                            "[BLOCKED LT-MCP-MALFORMED] Non-object JSON-RPC message rejected by the fail-closed MCP wrapper.").ConfigureAwait(false);
                    }
                }
                catch
                {
                    // Fail closed: malformed JSON cannot be evaluated and must not reach the child.
                    blocked = true;
                    await logOutput.WriteLineAsync(
                        "[BLOCKED LT-MCP-MALFORMED] Unparseable JSON-RPC line rejected by the fail-closed MCP wrapper.").ConfigureAwait(false);
                }

                if (!blocked)
                {
                    await proc.StandardInput.WriteLineAsync(line).ConfigureAwait(false);
                    await proc.StandardInput.FlushAsync(ct).ConfigureAwait(false);
                }
            }

            proc.StandardInput.Close();
        }, ct);

        await Task.WhenAll(clientToChildTask, childToClientTask, stderrTask).ConfigureAwait(false);
        await proc.WaitForExitAsync(ct).ConfigureAwait(false);
        return proc.ExitCode;
    }

    private static string BuildJsonRpcError(JsonElement idEl, int code, string message)
    {
        var obj = new JsonObject
        {
            ["jsonrpc"] = "2.0",
            ["id"] = JsonNode.Parse(idEl.GetRawText()),
            ["error"] = new JsonObject
            {
                ["code"] = code,
                ["message"] = message,
            },
        };
        return obj.ToJsonString();
    }

    private static string? ExtractGitHost(string fullTarget, string scpHostGroup)
    {
        if (!string.IsNullOrWhiteSpace(scpHostGroup))
        {
            return scpHostGroup.Trim().ToLowerInvariant();
        }

        if (Uri.TryCreate(fullTarget, UriKind.Absolute, out var uri) && !string.IsNullOrWhiteSpace(uri.Host))
        {
            return uri.Host.Trim().ToLowerInvariant();
        }

        return null;
    }

    private Dictionary<string, string>? LoadPinsUnlocked()
    {
        if (!File.Exists(_pinsPath))
        {
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }

        try
        {
            var dict = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(_pinsPath));
            return dict is not null
                ? new Dictionary<string, string>(dict, StringComparer.OrdinalIgnoreCase)
                : null;
        }
        catch
        {
            // Fail closed: a corrupted/unreadable pin store must not silently reset trust.
            return null;
        }
    }

    private void SavePinsUnlocked(Dictionary<string, string> pins)
    {
        var json = JsonSerializer.Serialize(pins, IndentedJsonOptions);
        var temporary = _pinsPath + ".tmp-" + Guid.NewGuid().ToString("N");
        File.WriteAllText(temporary, json, Encoding.UTF8);
        File.Move(temporary, _pinsPath, overwrite: true);
    }

    private (long Sequence, string PrevHash) ReadLastChainTipUnlocked()
    {
        if (!File.Exists(_receiptsPath))
        {
            return (0, new string('0', 64));
        }

        string? lastLine = null;
        foreach (var line in File.ReadLines(_receiptsPath))
        {
            if (!string.IsNullOrWhiteSpace(line))
            {
                lastLine = line;
            }
        }

        if (lastLine is null)
        {
            return (0, new string('0', 64));
        }

        try
        {
            var r = JsonSerializer.Deserialize<SignedActionReceipt>(lastLine);
            if (r is not null)
            {
                return (r.Sequence, r.EntryHash);
            }
        }
        catch
        {
            // Ignore malformed tail.
        }

        return (0, new string('0', 64));
    }

    private ECDsa LoadOrCreateSigningKeyUnlocked(out string fingerprint)
    {
        ECDsa ecdsa;
        if (File.Exists(_keyPath))
        {
            ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(File.ReadAllText(_keyPath));
        }
        else
        {
            ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var pem = ecdsa.ExportPkcs8PrivateKeyPem();
            File.WriteAllText(_keyPath, pem, Encoding.UTF8);
            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    File.SetUnixFileMode(_keyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
                catch
                {
                    // Best-effort 0600 on Unix.
                }
            }
        }

        var pubBytes = ecdsa.ExportSubjectPublicKeyInfo();
        fingerprint = Convert.ToHexString(SHA256.HashData(pubBytes))[..16].ToLowerInvariant();
        return ecdsa;
    }

    /// <summary>
    /// JSON-RPC ids are compared by raw text in the pending tools/list map; this comparer
    /// treats numerically equivalent JSON numbers (1, 1.0, 1e0) as the same id so a
    /// compliant client's numeric id match cannot bypass schema pinning.
    /// </summary>
    private sealed class JsonRpcIdKeyComparer : IEqualityComparer<string>
    {
        public static readonly JsonRpcIdKeyComparer Instance = new();

        public bool Equals(string? x, string? y) =>
            string.Equals(Normalize(x), Normalize(y), StringComparison.Ordinal);

        public int GetHashCode(string obj) =>
            StringComparer.Ordinal.GetHashCode(Normalize(obj));

        private static string Normalize(string? raw)
        {
            if (string.IsNullOrEmpty(raw))
            {
                return string.Empty;
            }

            var trimmed = raw.Trim();
            if (decimal.TryParse(trimmed, System.Globalization.NumberStyles.Float,
                    System.Globalization.CultureInfo.InvariantCulture, out var number))
            {
                return "num:" + number.ToString("G29", System.Globalization.CultureInfo.InvariantCulture);
            }

            return "raw:" + raw;
        }
    }

    // Stateful bounded newline reader: preserves leftover characters from each underlying read
    // across lines (a single ReadAsync may return multiple JSON-RPC lines) while capping the
    // buffered line length. An over-limit line returns TooLong immediately without buffering more.
    private sealed class BoundedLineReader
    {
        private readonly TextReader _reader;
        private readonly char[] _buffer = new char[4096];
        private int _start;
        private int _end;
        private bool _eof;

        public BoundedLineReader(TextReader reader) => _reader = reader;

        public async Task<(string? Line, bool TooLong)> ReadLineAsync(int maxChars, CancellationToken ct)
        {
            var sb = new StringBuilder(Math.Min(maxChars, 4096));
            while (true)
            {
                if (_start >= _end)
                {
                    if (_eof)
                    {
                        return sb.Length > 0 ? (sb.ToString(), false) : (null, false);
                    }

                    var read = await _reader.ReadAsync(_buffer.AsMemory(0, _buffer.Length), ct).ConfigureAwait(false);
                    _start = 0;
                    _end = read;
                    if (read <= 0)
                    {
                        _eof = true;
                        return sb.Length > 0 ? (sb.ToString(), false) : (null, false);
                    }
                }

                while (_start < _end)
                {
                    var ch = _buffer[_start++];
                    if (ch == '\n')
                    {
                        if (sb.Length > 0 && sb[^1] == '\r')
                        {
                            sb.Length--;
                        }

                        return (sb.ToString(), false);
                    }

                    if (sb.Length >= maxChars)
                    {
                        return (null, true);
                    }

                    sb.Append(ch);
                }
            }
        }
    }
}
