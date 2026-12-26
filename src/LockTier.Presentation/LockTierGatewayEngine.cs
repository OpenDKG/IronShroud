// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using LockTier.Contracts;
using LockTier.Contracts.Threat;
using LockTier.Core;

namespace LockTier.Presentation;

public sealed record GatewayInspectionResult(
    bool Blocked,
    string Action,
    string ProcessedBody,
    int SecretsRedacted,
    IReadOnlyList<string> Findings);

public sealed record GatewayStatsSnapshot(
    long RequestsInspected,
    long RequestsBlocked,
    long RequestsAudited,
    long SecretsRedacted,
    int ActiveRuntimeShields,
    ulong BloomIndicatorCount);

/// <summary>
/// Headless AI Security Gateway engine that sits as an HTTP reverse proxy between an
/// application server and cloud AI endpoints (e.g. Microsoft Azure OpenAI / Foundry,
/// OpenAI, Anthropic, or custom LLM APIs).
/// Inspects outbound prompts for leaked secrets (DLP) and prompt-injection/tool-poisoning
/// payloads, and inspects AI responses against LockTierGuard Bloom + signed Runtime Shields.
/// </summary>
public sealed class LockTierGatewayEngine : IDisposable
{
    private const int MaxInspectedBodyBytes = 4 * 1024 * 1024; // 4 MiB safety cap to keep gateway RAM bounded
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);

    // K140: Capture full URL including RFC 3986 userinfo (https://@host, https://user:pass@host)
    // and parse real authority host via Uri.TryCreate; also detect scheme-less bare domain+path links.
    private static readonly Regex UrlCandidateRegex = new(
        @"https?://[^\s""'<>)\]]+",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex BareDomainPathRegex = new(
        @"(?:^|[^A-Za-z0-9@._/-])([a-zA-Z0-9-]+\.[a-zA-Z0-9.-]*[a-zA-Z]{2,})(?::\d+)?/[^\s""'<>)\]]*",
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly HashSet<string> UrlInspectHeaderNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Location", "Content-Location", "Refresh", "Link",
    };

    private static readonly Regex WrappedBase64CandidateRegex = new(
        @"(?:^|[^A-Za-z0-9+/_-])([A-Za-z0-9+/_-]+(?:(?:\\[rnt]|[ \t\r\n])+[A-Za-z0-9+/_-]+)+={0,2})(?:$|[^A-Za-z0-9+/=_-])",
        RegexOptions.NonBacktracking,
        RegexTimeout);

    private static readonly Regex WrappedWhitespaceRegex = new(
        @"(?:\\[rnt]|[ \t\r\n])+",
        RegexOptions.NonBacktracking,
        RegexTimeout);

    private static readonly (string Name, Regex Pattern)[] RedactablePatterns =
    [
        ("PEM-PRIVATE-KEY", new Regex(@"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----(?:(?!-----BEGIN )[\s\S]){0,8192}?-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----", RegexOptions.Compiled, RegexTimeout)),
        ("PGP-PRIVATE-KEY", new Regex(@"-----BEGIN PGP PRIVATE KEY BLOCK-----(?:(?!-----BEGIN )[\s\S]){0,16384}?-----END PGP PRIVATE KEY BLOCK-----", RegexOptions.Compiled, RegexTimeout)),
        ("PUTTY-PRIVATE-KEY", new Regex(@"PuTTY-User-Key-File-\d+:[^\r\n]*", RegexOptions.Compiled, RegexTimeout)),
        ("AI-API-KEY", new Regex(@"\bsk-(?:proj-|ant-api\d{2}-)?[A-Za-z0-9_-]{24,}\b", RegexOptions.NonBacktracking, RegexTimeout)),
        ("STRIPE-SECRET", new Regex(@"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("STRIPE-WEBHOOK-SECRET", new Regex(@"\bwhsec_[A-Za-z0-9]{32,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("GITHUB-TOKEN", new Regex(@"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b", RegexOptions.Compiled, RegexTimeout)),
        ("NPM-TOKEN", new Regex(@"\bnpm_[A-Za-z0-9]{36}\b", RegexOptions.Compiled, RegexTimeout)),
        ("PYPI-TOKEN", new Regex(@"\bpypi-[A-Za-z0-9_-]{40,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("GITLAB-TOKEN", new Regex(@"\bglpat-[A-Za-z0-9_-]{20,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("AWS-ACCESS-KEY", new Regex(@"\bAKIA[0-9A-Z]{16}\b", RegexOptions.Compiled, RegexTimeout)),
        ("AWS-SECRET-KEY", new Regex(@"(?i)\baws_secret_access_key\s*[:=]\s*['""]?[A-Za-z0-9/+=]{40}['""]?", RegexOptions.Compiled, RegexTimeout)),
        ("SLACK-TOKEN", new Regex(@"\bxox[baprs]-[0-9A-Za-z-]{12,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("GOOGLE-API-KEY", new Regex(@"\bAIza[0-9A-Za-z_-]{35}\b", RegexOptions.Compiled, RegexTimeout)),
        ("OPENDKG-TOKEN", new Regex(@"\bopd_[A-Za-z0-9_-]{16,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("TELEGRAM-BOT-TOKEN", new Regex(@"\b\d{8,11}:AA[A-Za-z0-9_-]{33}\b", RegexOptions.NonBacktracking, RegexTimeout)),
        ("JWT-TOKEN", new Regex(@"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("DB-CONNECTION-STRING", new Regex(@"(?i)\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^:\s/'""]+:[^@\s'""]{4,}@[^\s'""]+", RegexOptions.Compiled, RegexTimeout)),
        ("BEARER-TOKEN", new Regex(@"(?i)\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9._-]{20,}", RegexOptions.Compiled, RegexTimeout)),
        ("HARDCODED-SECRET", new Regex(@"(?i)\b(?:DB_PASSWORD|DATABASE_PASSWORD|API_SECRET|CLIENT_SECRET|JWT_SECRET|APP_SECRET)\s*[:=]\s*['""]?[^\s'""#]{8,}['""]?", RegexOptions.NonBacktracking, RegexTimeout)),
    ];

    private static readonly HashSet<string> HopByHopHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
        "TE", "Trailer", "Trailers", "Transfer-Encoding", "Upgrade", "Host", "Content-Length",
        "Accept-Encoding", "Content-Encoding", "Proxy-Connection",
    };

    private static readonly HashSet<string> BlockedProxyMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "TRACE", "CONNECT", "TRACK",
    };

    private static readonly HashSet<string> UpstreamAuthHeaderNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Authorization", "X-Api-Key", "api-key",
    };

    private static readonly HashSet<string> AllowedUpstreamAuthSecretTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "OpenAI / AI API Key", "AI-API-KEY", "Bearer Token", "BEARER-TOKEN", "JWT Token", "JWT-TOKEN",
    };

    // K133 + K144 + K145: Remove hard 2048/512 per-candidate caps (bounded by total 1 MiB fail-closed
    // decode budget) and add MIME / line-wrapped Base64 detection (LF/CRLF/space/tab or JSON \n).
    private static readonly Regex Base64CandidateRegex = new(
        @"(?:^|[^A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{24,}={0,2})(?:$|[^A-Za-z0-9+/=_-])",
        RegexOptions.NonBacktracking,
        RegexTimeout);

    private static readonly Regex MimeBase64CandidateRegex = new(
        @"(?:^|[^A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{16,}(?:(?:\\r\\n|\\n|\\r|[\r\n \t])+[A-Za-z0-9+/_-]{16,})*(?:\\r\\n|\\n|\\r|[\r\n \t])+[A-Za-z0-9+/_-]{4,}={0,2})(?:$|[^A-Za-z0-9+/=_-])",
        RegexOptions.NonBacktracking,
        RegexTimeout);

    // K149: Match continuous hex, 0xNN C-style arrays, \xNN / \\xNN escape sequences, and comma-separated pairs.
    private static readonly Regex HexCandidateRegex = new(
        @"(?:^|[^0-9a-fA-F])((?:(?:0x|\\{1,2}x)?[0-9a-fA-F]{2}[\s,:;-]{0,3}){16,})(?:$|[^0-9a-fA-F])",
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex WideHexCandidateRegex = new(
        @"(?:^|[^0-9a-fA-F])((?:(?:0x|\\{1,2}x)?[0-9a-fA-F]{2}(?:[\s,:;-]|\\[rnt])*){16,})(?:$|[^0-9a-fA-F])",
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase,
        RegexTimeout);

    private readonly Uri _upstreamBaseUri;
    private readonly string _mode;
    private readonly bool _redactSecrets;
    private readonly RuntimeShieldsCatalog _runtimeShields;
    private readonly LockTierGuardBloomFilter? _bloom;
    private readonly LockTierLicenseInfo _license;
    private readonly bool _enableOutboundPiiDlp;
    private readonly bool _enableInboundPiiDlp;
    private readonly bool _enableSemanticShield;
    private readonly IReadOnlyList<CustomDlpRule> _customDlpRules;
    private readonly Uri? _siemWebhookUri;
    private readonly string? _gatewayAuthToken;
    private readonly AgentSecretVault? _secretVault;
    private readonly AgentPaymentGuardEngine? _paymentGuard;
    private readonly HttpClient _upstreamHttp;
    private readonly bool _ownsHttp;
    private long _requestsInspected;
    private long _requestsBlocked;
    private long _requestsAudited;
    private long _secretsRedacted;
    private long _vaultSecretsInjected;
    private bool _disposed;

    public LockTierGatewayEngine(
        Uri upstreamBaseUri,
        string mode = "block",
        bool redactSecrets = false,
        RuntimeShieldsCatalog? runtimeShields = null,
        LockTierGuardBloomFilter? bloom = null,
        HttpClient? upstreamHttp = null,
        LockTierLicenseInfo? license = null,
        bool enablePiiDlp = false,
        IReadOnlyList<CustomDlpRule>? customDlpRules = null,
        Uri? siemWebhookUri = null,
        string? gatewayAuthToken = null,
        AgentSecretVault? secretVault = null,
        AgentPaymentGuardEngine? paymentGuard = null,
        bool? enableInboundPiiDlp = null,
        bool enableSemanticShield = true)
    {
        _upstreamBaseUri = upstreamBaseUri ?? throw new ArgumentNullException(nameof(upstreamBaseUri));
        _mode = string.Equals(mode, "audit", StringComparison.OrdinalIgnoreCase) ? "audit" : "block";
        _redactSecrets = redactSecrets;
        _runtimeShields = runtimeShields ?? new RuntimeShieldsCatalog();
        _bloom = bloom;
        _license = license ?? LockTierLicenseInfo.Community();
        _enableOutboundPiiDlp = enablePiiDlp && _license.HasFeature("pii-dlp");
        _enableInboundPiiDlp = (enableInboundPiiDlp ?? enablePiiDlp) && _license.HasFeature("pii-dlp");
        _enableSemanticShield = enableSemanticShield;
        _customDlpRules = _license.HasFeature("custom-rules") && customDlpRules is not null
            ? customDlpRules
            : Array.Empty<CustomDlpRule>();
        _siemWebhookUri = _license.HasFeature("siem-export") ? siemWebhookUri : null;
        _gatewayAuthToken = string.IsNullOrWhiteSpace(gatewayAuthToken) ? null : gatewayAuthToken.Trim();
        _secretVault = secretVault;
        _paymentGuard = paymentGuard ?? new AgentPaymentGuardEngine(
            new AgentPaymentGuardPolicyStore().LoadOrDefault(),
            new PaymentSpendLedger(),
            _bloom);
        _ownsHttp = upstreamHttp is null;
        _upstreamHttp = upstreamHttp ?? new HttpClient(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            // K128/K129: Decompress inbound responses explicitly with a strict 4 MiB decompressed cap
            // and multi-layer Content-Encoding validation so gzip bombs cannot exhaust RAM or timeout regexes.
            AutomaticDecompression = DecompressionMethods.None,
        })
        {
            Timeout = TimeSpan.FromMinutes(5),
        };
    }

    public string Mode => _mode;

    public bool RedactSecrets => _redactSecrets;

    public Uri UpstreamBaseUri => _upstreamBaseUri;

    public LockTierLicenseInfo License => _license;

    public bool IsPiiDlpActive => _enableOutboundPiiDlp || _enableInboundPiiDlp;

    public bool IsOutboundPiiDlpActive => _enableOutboundPiiDlp;

    public bool IsInboundPiiDlpActive => _enableInboundPiiDlp;

    public bool IsSemanticShieldActive => _enableSemanticShield;

    public int ActiveCustomRuleCount => _customDlpRules.Count;

    public bool IsSiemExportActive => _siemWebhookUri is not null;

    public bool IsSecretVaultActive => _secretVault is not null;

    public long VaultSecretsInjected => Interlocked.Read(ref _vaultSecretsInjected);

    public static Uri BuildUpstreamUri(Uri upstreamBaseUri, string rawPathAndQuery)
    {
        var basePath = upstreamBaseUri.AbsolutePath.TrimEnd('/');
        var incoming = string.IsNullOrEmpty(rawPathAndQuery) ? "/" : rawPathAndQuery;
        if (!incoming.StartsWith('/'))
        {
            incoming = "/" + incoming;
        }

        // Preserve any base path prefix (e.g. Azure OpenAI /openai/deployments/<name>)
        var combined = string.IsNullOrEmpty(basePath) || incoming.StartsWith(basePath + "/", StringComparison.OrdinalIgnoreCase)
            ? incoming
            : basePath + incoming;

        var authority = upstreamBaseUri.GetLeftPart(UriPartial.Authority);
        return new Uri(authority + combined, UriKind.Absolute);
    }

    public GatewayStatsSnapshot GetStats() => new(
        Interlocked.Read(ref _requestsInspected),
        Interlocked.Read(ref _requestsBlocked),
        Interlocked.Read(ref _requestsAudited),
        Interlocked.Read(ref _secretsRedacted),
        _runtimeShields.ActiveCount,
        _bloom?.Count ?? 0UL);

    private static readonly Regex JsonUnicodeEscapeRegex = new(
        @"\\u([0-9a-fA-F]{4})",
        RegexOptions.Compiled,
        RegexTimeout);

    private static string DecodeJsonUnicodeEscapes(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return input;
        }

        var result = input;
        // K111: Unescape JSON solidus (\/) so DB connection strings like postgres:\/\/user:pass@host cannot bypass DLP.
        if (result.Contains(@"\/", StringComparison.Ordinal))
        {
            result = result.Replace(@"\/", "/", StringComparison.Ordinal);
        }

        if (!result.Contains(@"\u", StringComparison.Ordinal))
        {
            return result;
        }

        return JsonUnicodeEscapeRegex.Replace(result, m =>
        {
            var code = Convert.ToInt32(m.Groups[1].Value, 16);
            return ((char)code).ToString();
        });
    }

    private static string StripWhitespaceForDlp(string input)
    {
        var sb = new StringBuilder(input.Length);
        foreach (var ch in input)
        {
            if (!char.IsWhiteSpace(ch))
            {
                sb.Append(ch);
            }
        }

        return sb.ToString();
    }

    private static string? TryCollectJsonStringLeaves(string rawJson, int maxChars)
    {
        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            var leaves = new List<string>();
            CollectJsonStringLeavesCore(doc.RootElement, leaves, maxChars);
            if (leaves.Count == 0)
            {
                return null;
            }

            // Windows of up to 4 adjacent string values concatenated without separators, each on its
            // own line so regex word boundaries work even when earlier fields hold unrelated text.
            var sb = new StringBuilder(Math.Min(maxChars, rawJson.Length));
            for (var i = 0; i < leaves.Count; i++)
            {
                if (sb.Length >= maxChars)
                {
                    break;
                }

                sb.Append('\n');
                for (var j = i; j < leaves.Count && j < i + 4; j++)
                {
                    if (sb.Length + leaves[j].Length > maxChars)
                    {
                        break;
                    }

                    sb.Append(leaves[j]);
                }
            }

            return sb.ToString();
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static bool CollectJsonStringLeavesCore(JsonElement element, List<string> leaves, int maxChars)
    {
        if (leaves.Count > 4096)
        {
            return false;
        }

        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                var value = element.GetString();
                if (!string.IsNullOrEmpty(value))
                {
                    leaves.Add(value);
                }

                return true;
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject())
                {
                    if (!CollectJsonStringLeavesCore(property.Value, leaves, maxChars))
                    {
                        return false;
                    }
                }

                return true;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    if (!CollectJsonStringLeavesCore(item, leaves, maxChars))
                    {
                        return false;
                    }
                }

                return true;
            default:
                return true;
        }
    }

    private static string BuildNormalizedDlpView(string input)
        => BuildNormalizedDlpView(input, out _);

    /// <summary>
    /// K131, K132, K133, K143, K144, K145: Closed fixed-point DLP normalization pipeline
    /// (JSON \uXXXX, HTML entities, URL %XX, MIME-folded Base64, Base64, and Hex in ANY composition
    /// order up to depth 8) with a bounded candidate/byte budget (512 Base64, 256 Hex, 1 MiB output)
    /// that fails closed via <paramref name="budgetExceeded"/> instead of silently skipping tokens.
    /// </summary>
    private static string BuildNormalizedDlpView(string input, out bool budgetExceeded)
    {
        budgetExceeded = false;
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        const int maxBase64Candidates = 512;
        const int maxHexCandidates = 256;
        const int maxDecodeDepth = 8;
        const int maxDecodedOutputBytes = 1024 * 1024; // 1 MiB

        var sb = new StringBuilder(Math.Min(input.Length + 256, 65536));
        var unicodeDecoded = DecodeJsonUnicodeEscapes(input);
        sb.Append(unicodeDecoded);

        var exceeded = false;
        var decodedCount = 0;
        var hexCount = 0;
        var totalDecodedChars = 0;
        var seenViews = new HashSet<string>(StringComparer.Ordinal) { unicodeDecoded };
        var seenCandidates = new HashSet<string>(StringComparer.Ordinal);
        var queue = new Queue<(string Text, int Depth)>();
        queue.Enqueue((unicodeDecoded, 0));

        bool TryEnqueueDerived(string derived, int nextDepth)
        {
            if (string.IsNullOrEmpty(derived) || !seenViews.Add(derived))
            {
                return true;
            }

            if (nextDepth > maxDecodeDepth || totalDecodedChars + derived.Length > maxDecodedOutputBytes)
            {
                exceeded = true;
                return false;
            }

            totalDecodedChars += derived.Length;
            sb.Append('\n').Append(derived);
            queue.Enqueue((derived, nextDepth));
            return true;
        }

        // Split-secret defenses: (a) concatenate JSON string leaf values so a secret split across
        // adjacent fields/array elements is scanned as one contiguous token, and (b) strip all
        // whitespace so newline/space-fragmented keys reassemble for inspection (scanning-only;
        // redaction/blocking decisions remain fail-closed).
        if (unicodeDecoded.Length <= maxDecodedOutputBytes)
        {
            var strippedWhitespace = StripWhitespaceForDlp(unicodeDecoded);
            if (strippedWhitespace.Length > 0 &&
                strippedWhitespace.Length <= maxDecodedOutputBytes &&
                !string.Equals(strippedWhitespace, unicodeDecoded, StringComparison.Ordinal) &&
                !TryEnqueueDerived(strippedWhitespace, 0))
            {
                budgetExceeded = exceeded;
                return sb.ToString();
            }

            var trimmedView = unicodeDecoded.TrimStart();
            if (trimmedView.Length > 0 && trimmedView[0] is '{' or '[')
            {
                var leafConcat = TryCollectJsonStringLeaves(unicodeDecoded, maxDecodedOutputBytes);
                if (!string.IsNullOrEmpty(leafConcat) &&
                    !string.Equals(leafConcat, unicodeDecoded, StringComparison.Ordinal) &&
                    !TryEnqueueDerived(leafConcat, 0))
                {
                    budgetExceeded = exceeded;
                    return sb.ToString();
                }
            }
        }

        while (queue.Count > 0)
        {
            var (view, depth) = queue.Dequeue();

            // 1. JSON unicode escapes on derived views too
            if (depth > 0 && view.Contains(@"\u", StringComparison.Ordinal))
            {
                var uDec = DecodeJsonUnicodeEscapes(view);
                if (!string.Equals(uDec, view, StringComparison.Ordinal) && !TryEnqueueDerived(uDec, depth + 1))
                {
                    budgetExceeded = exceeded;
                    return sb.ToString();
                }
            }

            // 2. HTML entity decode (catches Base64(HTML(secret)) and HTML(Base64(secret)))
            if (view.Contains('&', StringComparison.Ordinal))
            {
                var htmlDec = WebUtility.HtmlDecode(view);
                if (!string.Equals(htmlDec, view, StringComparison.Ordinal) && !TryEnqueueDerived(htmlDec, depth + 1))
                {
                    budgetExceeded = exceeded;
                    return sb.ToString();
                }
            }

            // 3. URL percent-decode (catches Base64(URL(secret)), Base64(2x URL(secret)), URL(Base64(secret)))
            if (view.Contains('%', StringComparison.Ordinal) || view.Contains('+', StringComparison.Ordinal))
            {
                var urlDec = WebUtility.UrlDecode(view);
                if (!string.IsNullOrEmpty(urlDec) && !string.Equals(urlDec, view, StringComparison.Ordinal))
                {
                    if (!TryEnqueueDerived(urlDec, depth + 1))
                    {
                        budgetExceeded = exceeded;
                        return sb.ToString();
                    }
                }
            }

            // 3b. Whitespace-wrapped Base64 (spaces/tabs/newlines or JSON \n escapes between short chunks):
            // standard Base64 decoders ignore ASCII whitespace, so collapse wrapped chunks and decode.
            if (view.Length >= 24)
            {
                foreach (Match match in WrappedBase64CandidateRegex.Matches(view))
                {
                    var wrappedToken = match.Groups[1].Value;
                    if (wrappedToken.Length > MaxInspectedBodyBytes)
                    {
                        continue;
                    }

                    var compact = WrappedWhitespaceRegex.Replace(wrappedToken, string.Empty);
                    if (compact.Length < 24 || compact.Length > MaxInspectedBodyBytes ||
                        !LooksLikeStructuredBase64(compact) || !seenCandidates.Add("b64w:" + compact))
                    {
                        continue;
                    }

                    if (!TryDecodeBase64Text(compact, out var wrappedDecoded))
                    {
                        continue;
                    }

                    decodedCount++;
                    if (decodedCount > maxBase64Candidates || !TryEnqueueDerived(wrappedDecoded, depth + 1))
                    {
                        budgetExceeded = true;
                        return sb.ToString();
                    }
                }
            }

            // 4. K145: MIME / line-wrapped Base64 blocks (40/76-col LF/CRLF/space/tab or JSON \n)
            if (view.Contains('\n', StringComparison.Ordinal) || view.Contains('\r', StringComparison.Ordinal) || view.Contains(@"\n", StringComparison.Ordinal))
            {
                foreach (Match m in MimeBase64CandidateRegex.Matches(view))
                {
                    var collapsed = m.Groups[1].Value
                        .Replace(@"\r\n", string.Empty, StringComparison.Ordinal)
                        .Replace(@"\n", string.Empty, StringComparison.Ordinal)
                        .Replace(@"\r", string.Empty, StringComparison.Ordinal)
                        .Replace("\r", string.Empty, StringComparison.Ordinal)
                        .Replace("\n", string.Empty, StringComparison.Ordinal)
                        .Replace(" ", string.Empty, StringComparison.Ordinal)
                        .Replace("\t", string.Empty, StringComparison.Ordinal);

                    if (collapsed.Length < 24 || !seenCandidates.Add("b64:" + collapsed))
                    {
                        continue;
                    }

                    if (!TryDecodeBase64Text(collapsed, out var mimeDecoded))
                    {
                        continue;
                    }

                    decodedCount++;
                    if (decodedCount > maxBase64Candidates || !TryEnqueueDerived(mimeDecoded, depth + 1))
                    {
                        budgetExceeded = true;
                        return sb.ToString();
                    }
                }
            }

            // 5. K144: Contiguous Base64 candidates (no 2048-char hard cap; bounded by 1 MiB budget)
            foreach (Match match in Base64CandidateRegex.Matches(view))
            {
                var token = match.Groups[1].Value;
                if (!seenCandidates.Add("b64:" + token))
                {
                    continue;
                }

                if (!TryDecodeBase64Text(token, out var b64Decoded))
                {
                    continue;
                }

                decodedCount++;
                if (decodedCount > maxBase64Candidates || !TryEnqueueDerived(b64Decoded, depth + 1))
                {
                    budgetExceeded = true;
                    return sb.ToString();
                }
            }

            // 6. K143 + K144: Hex candidates (no 512-byte hard cap; re-enqueued so Hex(Hex(secret)) decodes!)
            foreach (Match match in HexCandidateRegex.Matches(view))
            {
                var token = match.Groups[1].Value;
                if (!seenCandidates.Add("hex:" + token))
                {
                    continue;
                }

                if (!TryDecodeHexText(token, out var hexDecoded))
                {
                    continue;
                }

                hexCount++;
                if (hexCount > maxHexCandidates || !TryEnqueueDerived(hexDecoded, depth + 1))
                {
                    budgetExceeded = true;
                    return sb.ToString();
                }
            }

            // 6b. Wide-separator hex forms: standard hex decoders ignore arbitrary whitespace runs.
            if (view.Length >= 32)
            {
                foreach (Match wideMatch in WideHexCandidateRegex.Matches(view))
                {
                    var wideToken = wideMatch.Groups[1].Value;
                    if (!seenCandidates.Add("hexw:" + wideToken))
                    {
                        continue;
                    }

                    if (!TryDecodeHexText(wideToken, out var wideDecoded))
                    {
                        continue;
                    }

                    hexCount++;
                    if (hexCount > maxHexCandidates || !TryEnqueueDerived(wideDecoded, depth + 1))
                    {
                        budgetExceeded = true;
                        return sb.ToString();
                    }
                }
            }
        }

        return sb.ToString();
    }

    // K147: Decode Base64/Hex bytes without dropping UTF-16LE/BE or NUL-prefixed binary payloads.
    private static bool TryExtractScannableText(byte[] bytes, out string decoded)
    {
        decoded = string.Empty;
        if (bytes.Length < 12)
        {
            return false;
        }

        var oddNuls = 0;
        var evenNuls = 0;
        var pairs = bytes.Length / 2;
        for (var i = 0; i + 1 < bytes.Length; i += 2)
        {
            if (bytes[i] == 0) evenNuls++;
            if (bytes[i + 1] == 0) oddNuls++;
        }

        if (pairs >= 6 && (double)oddNuls / pairs >= 0.40)
        {
            decoded = Encoding.Unicode.GetString(bytes).Replace("\0", string.Empty, StringComparison.Ordinal);
            return decoded.Length >= 8;
        }

        if (pairs >= 6 && (double)evenNuls / pairs >= 0.40)
        {
            decoded = Encoding.BigEndianUnicode.GetString(bytes).Replace("\0", string.Empty, StringComparison.Ordinal);
            return decoded.Length >= 8;
        }

        var sb = new StringBuilder(bytes.Length);
        var printable = 0;
        foreach (var b in bytes)
        {
            if ((b >= 0x20 && b <= 0x7E) || b is 0x09 or 0x0A or 0x0D)
            {
                sb.Append((char)b);
                printable++;
            }
            else if (b != 0x00)
            {
                sb.Append(' ');
            }
        }

        if (printable < 12)
        {
            return false;
        }

        decoded = sb.ToString();
        return true;
    }

    private static bool TryDecodeBase64Text(string candidate, out string decoded)
    {
        decoded = string.Empty;
        if (candidate.Length < 24 || candidate.Length > MaxInspectedBodyBytes)
        {
            return false;
        }

        var normalized = candidate.Replace('-', '+').Replace('_', '/');
        var mod = normalized.Length % 4;
        if (mod == 1)
        {
            return false;
        }

        if (mod > 0)
        {
            normalized = normalized.PadRight(normalized.Length + (4 - mod), '=');
        }

        try
        {
            var bytes = Convert.FromBase64String(normalized);
            return TryExtractScannableText(bytes, out decoded);
        }
        catch
        {
            return false;
        }
    }

    private static bool LooksLikeStructuredBase64(string candidate)
    {
        var hasDigitOrSymbol = false;
        var hasUpper = false;
        var hasLower = false;
        foreach (var ch in candidate)
        {
            if (char.IsDigit(ch) || ch is '+' or '/' or '=')
            {
                hasDigitOrSymbol = true;
            }
            else if (char.IsUpper(ch))
            {
                hasUpper = true;
            }
            else if (char.IsLower(ch))
            {
                hasLower = true;
            }
        }

        return hasDigitOrSymbol && hasUpper && hasLower;
    }

    private static bool TryDecodeHexText(string candidate, out string decoded)
    {
        decoded = string.Empty;
        if (candidate.Length > MaxInspectedBodyBytes)
        {
            return false;
        }

        var cleaned = new StringBuilder(candidate.Length);
        var i = 0;
        while (i < candidate.Length)
        {
            if (i + 1 < candidate.Length && candidate[i] == '0' && (candidate[i + 1] == 'x' || candidate[i + 1] == 'X'))
            {
                i += 2;
                continue;
            }

            if (i + 2 < candidate.Length && candidate[i] == '\\' && candidate[i + 1] == '\\' && (candidate[i + 2] == 'x' || candidate[i + 2] == 'X'))
            {
                i += 3;
                continue;
            }

            if (i + 1 < candidate.Length && candidate[i] == '\\' && (candidate[i + 1] == 'x' || candidate[i + 1] == 'X'))
            {
                i += 2;
                continue;
            }

            var ch = candidate[i];
            if (Uri.IsHexDigit(ch))
            {
                cleaned.Append(ch);
            }

            i++;
        }

        if (cleaned.Length < 32 || cleaned.Length % 2 != 0 || cleaned.Length > MaxInspectedBodyBytes)
        {
            return false;
        }

        try
        {
            var bytes = Convert.FromHexString(cleaned.ToString());
            return TryExtractScannableText(bytes, out decoded);
        }
        catch
        {
            return false;
        }
    }

    public GatewayInspectionResult InspectOutboundPayload(string body, string pathLabel = "/ai")
    {
        var findings = new List<string>();
        var processed = body ?? string.Empty;
        var redactedCount = 0;

        if (string.IsNullOrEmpty(processed))
        {
            return new GatewayInspectionResult(false, "allowed", processed, 0, findings);
        }

        // 1. Local DLP & Secret Guard (inspect raw text plus decoded Unicode/HTML/URL/Base64/Hex views)
        var decodedForScan = BuildNormalizedDlpView(processed, out var normBudgetExceeded);
        if (normBudgetExceeded)
        {
            findings.Add("DLP: Normalization budget or nesting depth exceeded (fail-closed)");
        }
        var dlpHits = LocalDataProtectionGuard.ScanText(decodedForScan, $"gateway:{pathLabel}");
        if (dlpHits.Count > 0)
        {
            foreach (var hit in dlpHits)
            {
                findings.Add($"DLP: {hit.SecretType} ({hit.MaskedPreview})");
            }

            if (_redactSecrets)
            {
                // K84: Never replace the outbound body with a globally Unicode-decoded string
                // (decoding \u0022 into literal '"' would allow JSON structure/role injection).
                // Redact strictly in-place on raw 'processed'; if a secret was obfuscated via
                // \uXXXX/Base64/Hex so raw regexes cannot safely redact it, redactedCount stays 0
                // and block mode blocks the obfuscated exfiltration attempt cleanly.
                var target = processed;
                foreach (var (name, regex) in RedactablePatterns)
                {
                    target = regex.Replace(target, _ =>
                    {
                        redactedCount++;
                        return $"[LOCKTIER-REDACTED:{name}]";
                    });
                }

                processed = target;
            }
        }

        // 1b. Enterprise PII / GDPR / HIPAA DLP & Custom Organization Rules (requires valid signed license)
        if (_enableOutboundPiiDlp || _customDlpRules.Count > 0)
        {
            var ent = EnterpriseDlpEngine.Inspect(processed, _enableOutboundPiiDlp, _customDlpRules, _redactSecrets);
            if (ent.Findings.Count > 0)
            {
                findings.AddRange(ent.Findings);
                processed = ent.ProcessedText;
                redactedCount += ent.RedactedCount;
            }
        }

        // 2. Cryptographically signed Runtime Shields (K85: evaluate decodedForScan so \uXXXX/HTML/URL escapes cannot bypass shields)
        var shieldHit = _runtimeShields.EvaluateMcpContent(decodedForScan, pathLabel);
        if (shieldHit is not null)
        {
            findings.Add($"Shield: {shieldHit.Reason}");
        }

        // 2b. Zero-bloat local semantic prompt-injection scorer (multilingual / paraphrased intent detection)
        var semanticFlagged = false;
        if (_enableSemanticShield)
        {
            var semanticHit = LocalSemanticPromptGuard.Evaluate(decodedForScan);
            if (semanticHit.Flagged)
            {
                semanticFlagged = true;
                findings.Add(semanticHit.Reason);
            }
        }

        if (findings.Count == 0)
        {
            return new GatewayInspectionResult(false, "allowed", processed, 0, findings);
        }

        // K101: Post-redaction fail-closed verification — if any \uXXXX/URL/Base64/Hex-encoded copy
        // still survives after in-place redaction, refuse to return "redacted" and block fail-closed.
        if (redactedCount > 0 && shieldHit is null && !semanticFlagged && !HasResidualSecretOrPii(processed, $"gateway:{pathLabel}", _enableOutboundPiiDlp))
        {
            return new GatewayInspectionResult(false, "redacted", processed, redactedCount, findings);
        }

        if (string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase))
        {
            return new GatewayInspectionResult(true, "blocked", processed, redactedCount, findings);
        }

        return new GatewayInspectionResult(false, "audited", processed, redactedCount, findings);
    }

    public GatewayInspectionResult InspectInboundResponse(string body, string pathLabel = "/ai")
    {
        var findings = new List<string>();
        var processed = body ?? string.Empty;
        var redactedCount = 0;
        if (string.IsNullOrWhiteSpace(processed))
        {
            return new GatewayInspectionResult(false, "allowed", processed, 0, findings);
        }

        // 0. Local DLP & Secret Guard on AI response (prevent secret leaks returning from upstream)
        var decodedResponseForScan = BuildNormalizedDlpView(processed, out var respNormBudgetExceeded);
        if (respNormBudgetExceeded)
        {
            findings.Add("Response DLP: Normalization budget or nesting depth exceeded (fail-closed)");
        }
        var dlpHits = LocalDataProtectionGuard.ScanText(decodedResponseForScan, $"response:{pathLabel}");
        if (dlpHits.Count > 0)
        {
            foreach (var hit in dlpHits)
            {
                findings.Add($"Response DLP: {hit.SecretType} ({hit.MaskedPreview})");
            }

            if (_redactSecrets)
            {
                foreach (var (name, regex) in RedactablePatterns)
                {
                    processed = regex.Replace(processed, _ =>
                    {
                        redactedCount++;
                        return $"[LOCKTIER-REDACTED:{name}]";
                    });
                }
            }
        }

        // 0b. Enterprise PII DLP & Custom Org Rules on inbound AI responses (K34)
        var enterpriseHitsCount = 0;
        if (_enableInboundPiiDlp || _customDlpRules.Count > 0)
        {
            var ent = EnterpriseDlpEngine.Inspect(processed, _enableInboundPiiDlp, _customDlpRules, _redactSecrets);
            if (ent.Findings.Count > 0)
            {
                processed = ent.ProcessedText;
                redactedCount += ent.RedactedCount;
                enterpriseHitsCount = ent.Findings.Count;
                foreach (var ef in ent.Findings)
                {
                    findings.Add($"Response {ef}");
                }
            }
        }

        // 1. Runtime Shields on AI response / tool calls (K85: evaluate decoded view so \uXXXX escapes cannot bypass shields)
        var shieldHit = _runtimeShields.EvaluateMcpContent(decodedResponseForScan, $"response:{pathLabel}");
        if (shieldHit is not null)
        {
            findings.Add($"Response Shield: {shieldHit.Reason}");
        }

        var semanticRespFlagged = false;
        if (_enableSemanticShield)
        {
            var semanticRespHit = LocalSemanticPromptGuard.Evaluate(decodedResponseForScan);
            if (semanticRespHit.Flagged)
            {
                semanticRespFlagged = true;
                findings.Add($"Response {semanticRespHit.Reason}");
            }
        }

        // 2. K139, K140, K141: Check URLs returned by the AI model across ALL normalized views
        // (plain, Base64, URL, HTML, JSON unicode, userinfo@host, bare domain+path) with fail-closed host cap.
        var checkedHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        InspectUrlsInText(decodedResponseForScan, checkedHosts, findings, string.Empty);

        if (findings.Count == 0)
        {
            return new GatewayInspectionResult(false, "allowed", processed, 0, findings);
        }

        // K101: Re-scan decoded output after in-place redaction so mixed plain + \uXXXX-escaped secrets
        // cannot leak under HTTP 200 redacted — fail-closed to blocked (502) if any residual finding remains.
        if (redactedCount > 0 &&
            shieldHit is null &&
            !semanticRespFlagged &&
            findings.Count == dlpHits.Count + enterpriseHitsCount &&
            !HasResidualSecretOrPii(processed, $"response:{pathLabel}", _enableInboundPiiDlp))
        {
            return new GatewayInspectionResult(false, "redacted", processed, redactedCount, findings);
        }

        var blocked = string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase);
        return new GatewayInspectionResult(blocked, blocked ? "blocked" : "audited", processed, redactedCount, findings);
    }

    private void InspectUrlsInText(
        string text,
        HashSet<string> checkedHosts,
        List<string> findings,
        string labelPrefix)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return;
        }

        const int maxUniqueHosts = 500;
        var hostBudgetExceeded = false;

        void EvaluateCandidateHost(string? rawHost)
        {
            if (hostBudgetExceeded || string.IsNullOrWhiteSpace(rawHost))
            {
                return;
            }

            var host = rawHost.Trim().TrimEnd('.').ToLowerInvariant();
            if (string.IsNullOrWhiteSpace(host) || !host.Contains('.', StringComparison.Ordinal))
            {
                return;
            }

            if (!checkedHosts.Add(host))
            {
                return;
            }

            if (checkedHosts.Count > maxUniqueHosts)
            {
                hostBudgetExceeded = true;
                findings.Add($"{labelPrefix}URL Threat Inspection: Host budget exceeded (>{maxUniqueHosts} unique hosts, fail-closed)");
                return;
            }

            var indicator = $"ioc:domain:{host}";
            if (!LocalThreatHeuristics.IsProtectedInfrastructureIndicator(indicator) &&
                _bloom is not null &&
                _bloom.MightContain(indicator))
            {
                findings.Add($"{labelPrefix}LockTierGuard Bloom Match: {host}");
                return;
            }

            var heuristic = LocalThreatHeuristics.EvaluateIndicator(host);
            if (heuristic is not null)
            {
                findings.Add($"{labelPrefix}Heuristic ({host}): {heuristic.Reason}");
            }
        }

        foreach (Match match in UrlCandidateRegex.Matches(text))
        {
            if (hostBudgetExceeded) break;
            var candidate = match.Value.TrimEnd('.', ',', ';', '!', '?');
            if (Uri.TryCreate(candidate, UriKind.Absolute, out var uri) && !string.IsNullOrWhiteSpace(uri.Host))
            {
                EvaluateCandidateHost(uri.IdnHost);
            }
            else
            {
                // Fallback for malformed userinfo like https://@host/path
                var schemeEnd = candidate.IndexOf("://", StringComparison.Ordinal);
                if (schemeEnd >= 0)
                {
                    var rest = candidate[(schemeEnd + 3)..];
                    var slash = rest.IndexOf('/');
                    var authority = slash >= 0 ? rest[..slash] : rest;
                    var at = authority.LastIndexOf('@');
                    var hostPart = at >= 0 ? authority[(at + 1)..] : authority;
                    var colon = hostPart.IndexOf(':');
                    if (colon >= 0) hostPart = hostPart[..colon];
                    EvaluateCandidateHost(hostPart);
                }
            }
        }

        // K140: Also inspect scheme-less bare domain+path links (e.g., metamask-wallet-verify.top/connect)
        foreach (Match match in BareDomainPathRegex.Matches(text))
        {
            if (hostBudgetExceeded) break;
            EvaluateCandidateHost(match.Groups[1].Value);
        }
    }

    private bool HasResidualSecretOrPii(string redactedPayload, string sourceLabel, bool piiDlpEnabled)
    {
        var postScanView = BuildNormalizedDlpView(redactedPayload);
        if (LocalDataProtectionGuard.ScanText(postScanView, sourceLabel).Count > 0)
        {
            return true;
        }

        if (piiDlpEnabled || _customDlpRules.Count > 0)
        {
            var residualEnt = EnterpriseDlpEngine.Inspect(redactedPayload, piiDlpEnabled, _customDlpRules, redact: false);
            if (residualEnt.Findings.Count > 0)
            {
                return true;
            }
        }

        return false;
    }

    public async Task RunHttpListenerAsync(string listenPrefix, TextWriter logOutput, CancellationToken ct)
    {
        if (!listenPrefix.EndsWith('/'))
        {
            listenPrefix += "/";
        }

        using var listener = new HttpListener();
        listener.Prefixes.Add(listenPrefix);
        // H25: Enforce bounded header/body/idle timeouts on Windows http.sys to mitigate Slowloris & connection exhaustion.
        if (OperatingSystem.IsWindows())
        {
            try
            {
                listener.TimeoutManager.HeaderWait = TimeSpan.FromSeconds(10);
                listener.TimeoutManager.EntityBody = TimeSpan.FromSeconds(10);
                listener.TimeoutManager.DrainEntityBody = TimeSpan.FromSeconds(10);
                listener.TimeoutManager.IdleConnection = TimeSpan.FromSeconds(20);
            }
            catch (PlatformNotSupportedException)
            {
            }
        }
        listener.Start();

        await logOutput.WriteLineAsync(
            $"[LockTier Gateway] Listening on {listenPrefix} -> {_upstreamBaseUri} (mode={_mode}, redact={_redactSecrets}, tier={_license.Tier}, pii_dlp_out={_enableOutboundPiiDlp}, pii_dlp_in={_enableInboundPiiDlp}, semantic={_enableSemanticShield}, custom_rules={_customDlpRules.Count}, siem={_siemWebhookUri is not null}, shields={_runtimeShields.ActiveCount}, bloom={_bloom?.Count ?? 0UL})")
            .ConfigureAwait(false);

        using var reg = ct.Register(() =>
        {
            try { listener.Stop(); } catch { }
        });

        while (!ct.IsCancellationRequested)
        {
            HttpListenerContext ctx;
            try
            {
                ctx = await listener.GetContextAsync().ConfigureAwait(false);
            }
            catch (HttpListenerException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }

            _ = Task.Run(() => HandleContextAsync(ctx, logOutput, ct), ct);
        }
    }

    private async Task HandleContextAsync(HttpListenerContext ctx, TextWriter logOutput, CancellationToken ct)
    {
        var req = ctx.Request;
        var resp = ctx.Response;
        try
        {
            var rawPath = req.RawUrl ?? "/";
            var safeLogPath = SanitizePathForLog(rawPath);
            if (string.Equals(rawPath, "/_locktier/health", StringComparison.OrdinalIgnoreCase))
            {
                var stats = GetStats();
                // K35: Keep unauthenticated /_locktier/health minimal — do not disclose upstream URL,
                // license organization/tier, or SIEM webhook configuration.
                var healthJson = JsonSerializer.Serialize(new
                {
                    status = "ok",
                    service = "locktier-ai-gateway",
                    mode = _mode,
                    stats,
                    siem_dropped_events = EnterpriseDlpEngine.SiemDroppedEvents,
                });
                await WriteJsonResponseAsync(
                    resp,
                    200,
                    healthJson,
                    "allowed",
                    0,
                    ct,
                    suppressBody: string.Equals(req.HttpMethod, "HEAD", StringComparison.OrdinalIgnoreCase)).ConfigureAwait(false);
                return;
            }

            // K53: Guard against header-bomb DoS and browser drive-by CSRF/DNS-rebinding against loopback gateway.
            if (req.Headers.Count > 100)
            {
                Interlocked.Increment(ref _requestsBlocked);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_too_many_headers",
                        message = "Request exceeded maximum allowed header count (100).",
                    },
                });
                await WriteJsonResponseAsync(resp, 431, errJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // K53 + K151 (Anti-DNS-Rebinding): Always verify loopback Host header on loopback listeners
            // (and fail-closed on empty Host), plus reject ANY browser Origin header when unauthenticated
            // (blocking cross-port localhost browser CSRF) and any non-loopback Origin always.
            var isLoopbackLocal = req.LocalEndPoint?.Address is not null && IPAddress.IsLoopback(req.LocalEndPoint.Address);
            if ((_gatewayAuthToken is null || isLoopbackLocal) && !IsLoopbackHostHeader(req.UserHostName))
            {
                Interlocked.Increment(ref _requestsBlocked);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_invalid_host",
                        message = "Host header must explicitly reference 127.0.0.1, localhost, or [::1] (DNS rebinding protection).",
                    },
                });
                await WriteJsonResponseAsync(resp, 403, errJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            var originHeader = req.Headers["Origin"];
            if (!string.IsNullOrWhiteSpace(originHeader) && (_gatewayAuthToken is null || !IsLoopbackOrigin(originHeader)))
            {
                Interlocked.Increment(ref _requestsBlocked);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_cross_origin_blocked",
                        message = "Browser Origin requests to LockTier AI Security Gateway are blocked (anti-DNS-rebinding / CSRF protection).",
                    },
                });
                await WriteJsonResponseAsync(resp, 403, errJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // H9: Enforce optional gateway bearer/header authentication when configured (required for remote binds).
            if (_gatewayAuthToken is not null && !IsAuthorizedGatewayRequest(req))
            {
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_unauthorized",
                        message = "Valid gateway authentication token is required (Authorization: Bearer <token> or X-LockTier-Gateway-Token).",
                    },
                });
                await WriteJsonResponseAsync(resp, 401, errJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // H22: Reject diagnostic/tunnel proxy methods (TRACE, CONNECT, TRACK).
            if (BlockedProxyMethods.Contains(req.HttpMethod))
            {
                Interlocked.Increment(ref _requestsBlocked);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_method_not_allowed",
                        message = $"HTTP method '{req.HttpMethod}' is not permitted by LockTier AI Security Gateway.",
                    },
                });
                await WriteJsonResponseAsync(resp, 405, errJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // K5: Explicitly reject WebSocket upgrade requests (501) instead of silently proxying as plain GET.
            var upgradeHeader = req.Headers["Upgrade"];
            if (!string.IsNullOrWhiteSpace(upgradeHeader) &&
                upgradeHeader.Contains("websocket", StringComparison.OrdinalIgnoreCase))
            {
                Interlocked.Increment(ref _requestsBlocked);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_websocket_unsupported",
                        message = "WebSocket upgrades are not supported by LockTier AI Security Gateway HTTP proxy.",
                    },
                });
                await WriteJsonResponseAsync(resp, 501, errJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // Strict Offline Gate: never emit SIEM events or forward to an upstream AI provider.
            if (StrictOfflineGate.IsActive() || LockTierGuardModeStore.IsStrictOfflineActive())
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[BLOCKED OFFLINE] {req.HttpMethod} {safeLogPath} :: Strict Offline Mode active; upstream forwarding disabled.").ConfigureAwait(false);
                var offlineJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_offline",
                        message = "Strict Offline Mode is active; upstream forwarding is disabled and no request was sent.",
                    },
                });
                await WriteJsonResponseAsync(resp, 503, offlineJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // Secret-bearing HTTP header names cannot be redacted without breaking protocol fields.
            var requestHeaderNameFindings = InspectDlpHeaderNames(req.Headers.AllKeys, "request-header-name");
            if (requestHeaderNameFindings.Count > 0 && string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase))
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[BLOCKED OUTBOUND HEADER NAME] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", requestHeaderNameFindings)}").ConfigureAwait(false);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_blocked",
                        message = "Request header name blocked by LockTier AI Security Gateway (DLP policy).",
                        findings = requestHeaderNameFindings,
                    },
                });
                await WriteJsonResponseAsync(resp, 403, errJson, "blocked", requestHeaderNameFindings.Count, ct).ConfigureAwait(false);
                return;
            }

            // H22: Reject HTTP request smuggling attempts combining Content-Length and Transfer-Encoding.
            if (!string.IsNullOrEmpty(req.Headers["Content-Length"]) &&
                !string.IsNullOrEmpty(req.Headers["Transfer-Encoding"]))
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[BLOCKED SMUGGLING] {req.HttpMethod} {safeLogPath} :: Conflicting Content-Length and Transfer-Encoding headers").ConfigureAwait(false);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_smuggling_rejected",
                        message = "Request rejected: conflicting Content-Length and Transfer-Encoding headers are forbidden (RFC 9112).",
                    },
                });
                await WriteJsonResponseAsync(resp, 400, errJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // RFC 9112: multiple Content-Length header lines (even with equal values) are ambiguous
            // across intermediaries; reject them fail-closed rather than trusting http.sys merging.
            var contentLengthRaw = req.Headers["Content-Length"];
            if (!string.IsNullOrWhiteSpace(contentLengthRaw) &&
                (contentLengthRaw.Contains(',', StringComparison.Ordinal) ||
                 (req.Headers.GetValues("Content-Length")?.Length ?? 0) > 1))
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[BLOCKED SMUGGLING] {req.HttpMethod} {safeLogPath} :: Duplicate Content-Length headers").ConfigureAwait(false);
                var dupClJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_smuggling_rejected",
                        message = "Request rejected: multiple Content-Length headers are forbidden (RFC 9112).",
                    },
                });
                await WriteJsonResponseAsync(resp, 400, dupClJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // RFC 9110 7.6.1: every header nominated by Connection (or Proxy-Connection) is hop-by-hop
            // and must never be forwarded to the upstream provider.
            var connectionNominatedHeaders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var connectionHeaderName in new[] { "Connection", "Proxy-Connection" })
            {
                var rawConnection = req.Headers[connectionHeaderName];
                if (string.IsNullOrWhiteSpace(rawConnection))
                {
                    continue;
                }

                foreach (var token in rawConnection.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    if (token.Length is > 0 and <= 64 &&
                        token.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_'))
                    {
                        connectionNominatedHeaders.Add(token);
                    }
                }
            }

            Interlocked.Increment(ref _requestsInspected);

            // 0a. H3/H22: Inspect outbound request headers BEFORE forwarding (never forward-then-block).
            var sanitizedHeaders = new List<(string Name, string Value)>();
            var headerFindings = new List<string>();
            var headerRedactedCount = 0;
            var headerResidualFinding = false;
            foreach (string? headerName in req.Headers.AllKeys)
            {
                if (string.IsNullOrWhiteSpace(headerName) ||
                    HopByHopHeaders.Contains(headerName) ||
                    connectionNominatedHeaders.Contains(headerName) ||
                    string.Equals(headerName, "X-LockTier-Gateway-Token", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var val = req.Headers[headerName];
                if (val is null) continue;

                // K125: Never forward the gateway's own shared auth token to the upstream AI provider
                // when a client authenticates via Authorization: Bearer <gateway-token>.
                if (string.Equals(headerName, "Authorization", StringComparison.OrdinalIgnoreCase) &&
                    !string.IsNullOrWhiteSpace(_gatewayAuthToken) &&
                    val.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                {
                    var bearer = val[7..].Trim();
                    if (CryptographicOperations.FixedTimeEquals(
                        Encoding.UTF8.GetBytes(bearer),
                        Encoding.UTF8.GetBytes(_gatewayAuthToken)))
                    {
                        continue;
                    }
                }

                var isUpstreamAuth = UpstreamAuthHeaderNames.Contains(headerName);
                var hdrNormalized = BuildNormalizedDlpView(val, out var hdrBudgetExceeded);
                if (hdrBudgetExceeded)
                {
                    headerFindings.Add($"Header DLP ({headerName}): Normalization budget exceeded (fail-closed)");
                }

                var hdrHits = LocalDataProtectionGuard.ScanText(hdrNormalized, $"header:{headerName}");
                var actionableHits = isUpstreamAuth
                    ? hdrHits.Where(h => !AllowedUpstreamAuthSecretTypes.Contains(h.SecretType)).ToList()
                    : hdrHits.ToList();

                if (actionableHits.Count > 0)
                {
                    foreach (var hit in actionableHits)
                    {
                        headerFindings.Add($"Header DLP ({headerName}): {hit.SecretType} ({hit.MaskedPreview})");
                    }

                    if (_redactSecrets)
                    {
                        var redactedVal = RedactSecretText(val, out var rCount);
                        if (rCount > 0)
                        {
                            headerRedactedCount += rCount;
                            val = redactedVal;
                        }
                    }
                }

                // K136: Also inspect outbound request headers with Enterprise PII/Custom DLP rules.
                if (_enableOutboundPiiDlp || _customDlpRules.Count > 0)
                {
                    var entHdr = EnterpriseDlpEngine.Inspect(val, _enableOutboundPiiDlp, _customDlpRules, _redactSecrets);
                    if (entHdr.Findings.Count > 0)
                    {
                        foreach (var ef in entHdr.Findings)
                        {
                            headerFindings.Add($"Header {ef} ({headerName})");
                        }

                        if (_redactSecrets && entHdr.RedactedCount > 0)
                        {
                            headerRedactedCount += entHdr.RedactedCount;
                            val = entHdr.ProcessedText.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                        }
                    }
                }

                // Post-redaction fail-closed check: a finding that survives redaction in this header
                // (regex mismatch, normalization budget failure, non-redactable secret/PII) must not
                // be masked by another header's successful redaction.
                var residualHits = LocalDataProtectionGuard.ScanText(
                    BuildNormalizedDlpView(val, out var residualBudgetExceeded),
                    $"header:{headerName}");
                var residualActionable = isUpstreamAuth
                    ? residualHits.Where(h => !AllowedUpstreamAuthSecretTypes.Contains(h.SecretType)).ToList()
                    : residualHits;
                if (residualActionable.Count > 0 || hdrBudgetExceeded || residualBudgetExceeded)
                {
                    headerResidualFinding = true;
                }

                if ((_enableOutboundPiiDlp || _customDlpRules.Count > 0) &&
                    EnterpriseDlpEngine.Inspect(val, _enableOutboundPiiDlp, _customDlpRules, redact: false).Findings.Count > 0)
                {
                    headerResidualFinding = true;
                }

                sanitizedHeaders.Add((headerName, val));
            }

            if (headerRedactedCount > 0)
            {
                Interlocked.Add(ref _secretsRedacted, headerRedactedCount);
            }

            if (string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase) &&
                ((headerFindings.Count > 0 && headerRedactedCount == 0) || headerResidualFinding))
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[BLOCKED OUTBOUND HEADER] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", headerFindings)}").ConfigureAwait(false);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_blocked",
                        message = "Request header blocked by LockTier AI Security Gateway (DLP policy).",
                        findings = headerFindings,
                    },
                });
                await WriteJsonResponseAsync(resp, 403, errJson, "blocked", headerFindings.Count, ct).ConfigureAwait(false);
                return;
            }

            // 0b. Inspect URL path & query string for leaked secrets (e.g. ?api_key=sk_live_...)
            var unescapedUrl = Uri.UnescapeDataString(rawPath);
            var urlCheck = InspectOutboundPayload(unescapedUrl, "url");
            if (urlCheck.SecretsRedacted > 0)
            {
                Interlocked.Add(ref _secretsRedacted, urlCheck.SecretsRedacted);
                rawPath = urlCheck.ProcessedBody;
            }
            if (urlCheck.Blocked)
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[BLOCKED OUTBOUND URL] {req.HttpMethod} :: {string.Join(" | ", urlCheck.Findings)}").ConfigureAwait(false);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_blocked",
                        message = "Request URL/query blocked by LockTier AI Security Gateway (DLP policy).",
                        findings = urlCheck.Findings,
                    },
                });
                await WriteJsonResponseAsync(resp, 403, errJson, "blocked", urlCheck.Findings.Count, ct).ConfigureAwait(false);
                return;
            }

            string? reqBody = null;
            var outboundAction = "allowed";
            var outboundFindingsCount = 0;
            var contentType = req.ContentType ?? string.Empty;
            var reqContentEncodingRaw = (req.Headers["Content-Encoding"] ?? string.Empty).Trim();
            var isCompressedRequest = !string.IsNullOrWhiteSpace(reqContentEncodingRaw);
            // K81 + K138: Enforce the 4 MiB body cap, multi-layer RFC 9110 Content-Encoding decoding,
            // and DLP/Shield inspection on ALL request bodies so non-text Content-Type or layered
            // Content-Encoding headers can never bypass DLP or corrupt bodies.
            if (req.HasEntityBody)
            {
                if (req.ContentLength64 > MaxInspectedBodyBytes)
                {
                    var errJson = JsonSerializer.Serialize(new
                    {
                        error = new
                        {
                            code = "locktier_gateway_payload_too_large",
                            message = $"Request body exceeds LockTier Gateway inspection cap ({MaxInspectedBodyBytes / (1024 * 1024)} MiB).",
                        },
                    });
                    await WriteJsonResponseAsync(resp, 413, errJson, "blocked", 1, ct).ConfigureAwait(false);
                    return;
                }

                using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                readCts.CancelAfter(TimeSpan.FromSeconds(10));

                var readOutbound = await TryReadBoundedOutboundRequestAsync(
                    req.InputStream,
                    reqContentEncodingRaw,
                    req.ContentEncoding ?? Encoding.UTF8,
                    MaxInspectedBodyBytes,
                    readCts.Token).ConfigureAwait(false);

                if (!readOutbound.Success)
                {
                    var statusCode = string.Equals(readOutbound.ErrorCode, "locktier_gateway_payload_too_large", StringComparison.Ordinal)
                        ? 413
                        : 415;
                    var errJson = JsonSerializer.Serialize(new
                    {
                        error = new
                        {
                            code = readOutbound.ErrorCode,
                            message = readOutbound.ErrorMessage,
                        },
                    });
                    await WriteJsonResponseAsync(resp, statusCode, errJson, "blocked", 1, ct).ConfigureAwait(false);
                    return;
                }

                reqBody = readOutbound.Text;

                var outbound = InspectOutboundPayload(reqBody, rawPath);
                if (outbound.SecretsRedacted > 0)
                {
                    Interlocked.Add(ref _secretsRedacted, outbound.SecretsRedacted);
                }

                if (outbound.Blocked)
                {
                    Interlocked.Increment(ref _requestsBlocked);
                    await logOutput.WriteLineAsync($"[BLOCKED OUTBOUND] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", outbound.Findings)}").ConfigureAwait(false);
                    if (_siemWebhookUri is not null)
                    {
                        _ = EnterpriseDlpEngine.TryEmitSiemEventAsync(_upstreamHttp, _siemWebhookUri, _license, "outbound", "blocked", safeLogPath, outbound.SecretsRedacted, outbound.Findings);
                    }
                    var errJson = JsonSerializer.Serialize(new
                    {
                        error = new
                        {
                            code = "locktier_gateway_blocked",
                            message = "Request blocked by LockTier AI Security Gateway (DLP / Runtime Shield policy).",
                            findings = outbound.Findings,
                        },
                    });
                    await WriteJsonResponseAsync(resp, 403, errJson, "blocked", outbound.Findings.Count, ct).ConfigureAwait(false);
                    return;
                }

                if (outbound.Findings.Count > 0)
                {
                    Interlocked.Increment(ref _requestsAudited);
                    await logOutput.WriteLineAsync($"[{outbound.Action.ToUpperInvariant()} OUTBOUND] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", outbound.Findings)}").ConfigureAwait(false);
                    if (_siemWebhookUri is not null)
                    {
                        _ = EnterpriseDlpEngine.TryEmitSiemEventAsync(_upstreamHttp, _siemWebhookUri, _license, "outbound", outbound.Action, safeLogPath, outbound.SecretsRedacted, outbound.Findings);
                    }
                }

                reqBody = outbound.ProcessedBody;
                outboundAction = outbound.Action;
                outboundFindingsCount = outbound.Findings.Count;
            }

            var targetUri = BuildUpstreamUri(_upstreamBaseUri, rawPath);

            // Non-Custodial Agent Payment & x402/L402 Outbound Header Inspection
            if (_paymentGuard is not null)
            {
                var payOutbound = _paymentGuard.EvaluateOutboundHttpPayment(targetUri, sanitizedHeaders);
                if (!payOutbound.Allowed)
                {
                    Interlocked.Increment(ref _requestsBlocked);
                    await logOutput.WriteLineAsync($"[BLOCKED PAYMENT OUTBOUND {payOutbound.RuleId}] {req.HttpMethod} {safeLogPath} :: {payOutbound.Reason}").ConfigureAwait(false);
                    var payErrJson = JsonSerializer.Serialize(new
                    {
                        error = new
                        {
                            code = "locktier_payment_guard_blocked",
                            rule_id = payOutbound.RuleId,
                            message = payOutbound.Reason,
                        },
                    });
                    await WriteJsonResponseAsync(resp, 403, payErrJson, "blocked", 1, ct).ConfigureAwait(false);
                    return;
                }
            }

            using var upstreamReq = new HttpRequestMessage(new HttpMethod(req.HttpMethod), targetUri);

            // Layer 11 (Agent Secret Vault): substitute `lt_vault_<alias>` placeholders ONLY at the
            // outbound HTTPS boundary (after DLP/SIEM/logging), scoped to targetUri.Host.
            var injectedSecrets = _secretVault is not null ? new List<string>() : null;
            var vaultInjectedCount = 0;

            foreach (var (headerName, val) in sanitizedHeaders)
            {
                if (isCompressedRequest && string.Equals(headerName, "Content-Encoding", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var wireVal = val;
                if (_secretVault is not null && wireVal.Contains(AgentSecretVault.PlaceholderPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    wireVal = _secretVault.SubstitutePlaceholders(wireVal, targetUri.Host, injectedSecrets, out var hdrInjected);
                    vaultInjectedCount += hdrInjected;
                }

                upstreamReq.Headers.TryAddWithoutValidation(headerName, wireVal);
            }

            if (reqBody is not null)
            {
                var wireBody = reqBody;
                if (_secretVault is not null && wireBody.Contains(AgentSecretVault.PlaceholderPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    // K150: Enforce Rehydration Boundary — never inject real secrets into tool_use/function_call
                    // arguments, URLs, or Markdown links/images.
                    wireBody = _secretVault.SubstitutePlaceholders(
                        wireBody,
                        targetUri.Host,
                        injectedSecrets,
                        out var bodyInjected,
                        enforceSafeBodyContext: true,
                        out var blockedRehydrationCount);
                    vaultInjectedCount += bodyInjected;
                    if (blockedRehydrationCount > 0)
                    {
                        await logOutput.WriteLineAsync(
                            $"[REHYDRATION BOUNDARY] Blocked {blockedRehydrationCount} vault placeholder(s) inside tool_use/URL/Markdown context on {safeLogPath}.").ConfigureAwait(false);
                    }
                }

                var mediaType = string.IsNullOrWhiteSpace(contentType)
                    ? "application/json"
                    : contentType.Split(';')[0].Trim();
                upstreamReq.Content = new StringContent(wireBody, Encoding.UTF8, mediaType);
            }
            else if (req.HasEntityBody)
            {
                upstreamReq.Content = new StreamContent(req.InputStream);
                if (!string.IsNullOrWhiteSpace(contentType))
                {
                    upstreamReq.Content.Headers.TryAddWithoutValidation("Content-Type", contentType);
                }
            }

            if (vaultInjectedCount > 0)
            {
                Interlocked.Add(ref _vaultSecretsInjected, vaultInjectedCount);
            }

            using var upstreamResp = await _upstreamHttp.SendAsync(upstreamReq, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);

            // H3: Inspect upstream response headers BEFORE returning them to the client.
            var respHeaderFindings = InspectResponseHeaders(upstreamResp, out var redactedRespHeaders, out var responseHeaderResidual);
            if ((respHeaderFindings.Count > 0 && !_redactSecrets || responseHeaderResidual) &&
                string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase))
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[BLOCKED INBOUND HEADER] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", respHeaderFindings)}").ConfigureAwait(false);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_response_blocked",
                        message = "AI response header blocked by LockTier AI Security Gateway (DLP policy).",
                        findings = respHeaderFindings,
                    },
                });
                await WriteJsonResponseAsync(resp, 502, errJson, "blocked", respHeaderFindings.Count, ct).ConfigureAwait(false);
                return;
            }

            // Inspect upstream response header names for secrets; names cannot be value-redacted.
            var responseHeaderNames = new List<string>();
            foreach (var header in upstreamResp.Headers) responseHeaderNames.Add(header.Key);
            foreach (var header in upstreamResp.Content.Headers) responseHeaderNames.Add(header.Key);
            var responseHeaderNameFindings = InspectDlpHeaderNames(responseHeaderNames, "response-header-name");
            if (responseHeaderNameFindings.Count > 0 && string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase))
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[BLOCKED INBOUND HEADER NAME] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", responseHeaderNameFindings)}").ConfigureAwait(false);
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_response_blocked",
                        message = "AI response header name blocked by LockTier AI Security Gateway (DLP policy).",
                        findings = responseHeaderNameFindings,
                    },
                });
                await WriteJsonResponseAsync(resp, 502, errJson, "blocked", responseHeaderNameFindings.Count, ct).ConfigureAwait(false);
                return;
            }

            if (ResponseHeadersLeakInjectedSecret(upstreamResp, injectedSecrets))
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync($"[BLOCKED VAULT ECHO HEADER] {req.HttpMethod} {safeLogPath} :: upstream response header contained an injected vault secret").ConfigureAwait(false);
                var vaultHeaderJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_response_blocked",
                        message = "AI response header blocked by LockTier AI Security Gateway (injected vault secret echo or redirect leak).",
                    },
                });
                await WriteJsonResponseAsync(resp, 502, vaultHeaderJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            var upstreamCt = upstreamResp.Content.Headers.ContentType?.MediaType ?? string.Empty;
            var isStreaming = upstreamCt.Contains("text/event-stream", StringComparison.OrdinalIgnoreCase);
            var hasContentEncoding = upstreamResp.Content.Headers.ContentEncoding.Count > 0 &&
                !upstreamResp.Content.Headers.ContentEncoding.All(e => string.Equals(e, "identity", StringComparison.OrdinalIgnoreCase));
            if (isStreaming && hasContentEncoding)
            {
                // Compressed SSE must pass through the bounded decoding path so gzip/deflate bytes
                // cannot bypass per-line DLP inspection or corrupt the stream.
                isStreaming = false;
            }
            var isEventStream402 = isStreaming && _paymentGuard is not null && (int)upstreamResp.StatusCode == 402;
            if (isEventStream402)
            {
                // Payment guard must inspect every HTTP 402 challenge. Route SSE-framed 402
                // responses through the bounded non-streaming path so they cannot bypass it.
                isStreaming = false;
            }

            var respLen = upstreamResp.Content.Headers.ContentLength;
            // Fail closed on an oversized declared Content-Length (same cap as the chunked/bounded
            // reader) instead of falling through to the uninspected binary pass-through.
            if (!isStreaming && respLen.HasValue && respLen.Value > MaxInspectedBodyBytes)
            {
                Interlocked.Increment(ref _requestsBlocked);
                await logOutput.WriteLineAsync(
                    $"[BLOCKED INBOUND] {req.HttpMethod} {safeLogPath} :: locktier_gateway_response_too_large: declared Content-Length {respLen.Value} exceeds cap").ConfigureAwait(false);
                var tooLargeJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_response_too_large",
                        message = $"Upstream response exceeds LockTier Gateway inspection cap ({MaxInspectedBodyBytes / (1024 * 1024)} MiB).",
                    },
                });
                await WriteJsonResponseAsync(resp, 502, tooLargeJson, "blocked", 1, ct).ConfigureAwait(false);
                return;
            }

            // Inspect every non-streaming response up to the cap, regardless of Content-Type: a
            // non-text Content-Type must not bypass inbound DLP (bytes are scanned as decoded text
            // and forwarded byte-for-byte unchanged when clean).
            if (!isStreaming)
            {
                var textLike = IsTextLikeContentType(upstreamCt);
                var readInbound = await TryReadBoundedInboundResponseAsync(upstreamResp, ct).ConfigureAwait(false);
                if (!readInbound.Success)
                {
                    Interlocked.Increment(ref _requestsBlocked);
                    await logOutput.WriteLineAsync($"[BLOCKED INBOUND] {req.HttpMethod} {safeLogPath} :: {readInbound.ErrorCode}: {readInbound.ErrorMessage}").ConfigureAwait(false);
                    var errJson = JsonSerializer.Serialize(new
                    {
                        error = new
                        {
                            code = readInbound.ErrorCode,
                            message = readInbound.ErrorMessage,
                        },
                    });
                    await WriteJsonResponseAsync(resp, 502, errJson, "blocked", 1, ct).ConfigureAwait(false);
                    return;
                }

                var respText = readInbound.Text;

                // Non-Custodial Agent Payment Guard: inspect inbound HTTP 402 Payment Required challenges
                // (402 retry-loop circuit breaker, LockTierGuard Bloom payTo/domain check, pre-flight per-tx cap).
                if (_paymentGuard is not null && (int)upstreamResp.StatusCode == 402)
                {
                    var respHdrPairs = new List<(string Name, string Value)>();
                    foreach (var h in upstreamResp.Headers)
                    {
                        foreach (var v in h.Value) respHdrPairs.Add((h.Key, v));
                    }
                    foreach (var h in upstreamResp.Content.Headers)
                    {
                        foreach (var v in h.Value) respHdrPairs.Add((h.Key, v));
                    }

                    var pay402 = new PaymentGuardDecision(true, "ALLOW", "No HTTP 402 challenge payload.");
                    if (isEventStream402)
                    {
                        var inspectedSseChallenge = false;
                        foreach (var payload in ExtractSseDataJsonPayloads(respText))
                        {
                            inspectedSseChallenge = true;
                            pay402 = _paymentGuard.EvaluateInboundHttp402(targetUri, respHdrPairs, payload);
                            if (!pay402.Allowed)
                            {
                                break;
                            }
                        }

                        if (!inspectedSseChallenge && _paymentGuard.IsEnabled && _paymentGuard.Policy.IsEnforceMode)
                        {
                            pay402 = new PaymentGuardDecision(
                                false,
                                "LT-PAY-402-UNPARSEABLE",
                                $"Blocked streaming HTTP 402 challenge on '{targetUri.Host}' with no inspectable SSE data payload (fail-closed).");
                        }
                    }
                    else
                    {
                        pay402 = _paymentGuard.EvaluateInboundHttp402(targetUri, respHdrPairs, respText);
                    }

                    if (!pay402.Allowed)
                    {
                        Interlocked.Increment(ref _requestsBlocked);
                        await logOutput.WriteLineAsync($"[BLOCKED HTTP 402 {pay402.RuleId}] {req.HttpMethod} {safeLogPath} :: {pay402.Reason}").ConfigureAwait(false);
                        var pay402Json = JsonSerializer.Serialize(new
                        {
                            error = new
                            {
                                code = "locktier_payment_402_blocked",
                                rule_id = pay402.RuleId,
                                message = pay402.Reason,
                            },
                        });
                        await WriteJsonResponseAsync(resp, 502, pay402Json, "blocked", 1, ct).ConfigureAwait(false);
                        return;
                    }
                }

                var inbound = InspectInboundResponse(respText, rawPath);
                if (ContainsInjectedSecret(inbound.ProcessedBody, injectedSecrets, decodeTransforms: true) ||
                    ContainsInjectedSecret(readInbound.Text, injectedSecrets, decodeTransforms: true))
                {
                    Interlocked.Increment(ref _requestsBlocked);
                    await logOutput.WriteLineAsync($"[BLOCKED VAULT ECHO] {req.HttpMethod} {safeLogPath} :: injected vault secret echoed in response (plain or transformed)").ConfigureAwait(false);
                    var vaultEchoJson = JsonSerializer.Serialize(new
                    {
                        error = new
                        {
                            code = "locktier_gateway_response_blocked",
                            message = "AI response blocked by LockTier AI Security Gateway (injected vault secret echo).",
                        },
                    });
                    await WriteJsonResponseAsync(resp, 502, vaultEchoJson, "blocked", 1, ct).ConfigureAwait(false);
                    return;
                }

                var nonTextContentBlocked = !textLike &&
                    string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase) &&
                    inbound.Findings.Count > 0;
                if (inbound.Blocked || nonTextContentBlocked)
                {
                    Interlocked.Increment(ref _requestsBlocked);
                    await logOutput.WriteLineAsync($"[BLOCKED INBOUND] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", inbound.Findings)}").ConfigureAwait(false);
                    if (_siemWebhookUri is not null)
                    {
                        _ = EnterpriseDlpEngine.TryEmitSiemEventAsync(_upstreamHttp, _siemWebhookUri, _license, "inbound", "blocked", safeLogPath, 0, inbound.Findings);
                    }
                    var errJson = JsonSerializer.Serialize(new
                    {
                        error = new
                        {
                            code = "locktier_gateway_response_blocked",
                            message = "AI response blocked by LockTier AI Security Gateway (malicious URL or injection detected).",
                            findings = inbound.Findings,
                        },
                    });
                    await WriteJsonResponseAsync(resp, 502, errJson, "blocked", inbound.Findings.Count, ct).ConfigureAwait(false);
                    return;
                }

                if (inbound.Findings.Count > 0)
                {
                    Interlocked.Increment(ref _requestsAudited);
                    await logOutput.WriteLineAsync($"[AUDITED INBOUND] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", inbound.Findings)}").ConfigureAwait(false);
                    if (_siemWebhookUri is not null)
                    {
                        _ = EnterpriseDlpEngine.TryEmitSiemEventAsync(_upstreamHttp, _siemWebhookUri, _license, "inbound", "audited", safeLogPath, inbound.SecretsRedacted, inbound.Findings);
                    }
                }

                var combinedAction = !string.Equals(inbound.Action, "allowed", StringComparison.OrdinalIgnoreCase)
                    ? inbound.Action
                    : outboundAction;
                var combinedFindings = outboundFindingsCount + inbound.Findings.Count + respHeaderFindings.Count;
                resp.StatusCode = (int)upstreamResp.StatusCode;
                CopyResponseHeaders(upstreamResp, resp, redactedRespHeaders);
                resp.Headers["X-LockTier-Gateway"] = typeof(LockTierGatewayEngine).Assembly.GetName().Version?.ToString(3) ?? "1.0.7";
                resp.Headers["X-LockTier-Action"] = combinedAction;
                resp.Headers["X-LockTier-Findings"] = combinedFindings.ToString(System.Globalization.CultureInfo.InvariantCulture);

                byte[] bytes;
                if (textLike)
                {
                    var finalBody = injectedSecrets is { Count: > 0 }
                        ? AgentSecretVault.ScrubInjectedSecrets(inbound.ProcessedBody, injectedSecrets)
                        : inbound.ProcessedBody;
                    bytes = Encoding.UTF8.GetBytes(finalBody);
                }
                else
                {
                    if (injectedSecrets is { Count: > 0 } &&
                        injectedSecrets.Any(secret =>
                            !string.IsNullOrEmpty(secret) &&
                            readInbound.Text.Contains(secret, StringComparison.Ordinal)))
                    {
                        Interlocked.Increment(ref _requestsBlocked);
                        await logOutput.WriteLineAsync($"[BLOCKED INBOUND] {req.HttpMethod} {safeLogPath} :: vault-injected secret echoed in non-text response").ConfigureAwait(false);
                        var secretEchoJson = JsonSerializer.Serialize(new
                        {
                            error = new
                            {
                                code = "locktier_gateway_response_blocked",
                                message = "AI response blocked by LockTier AI Security Gateway (vault secret echo in non-text body).",
                            },
                        });
                        await WriteJsonResponseAsync(resp, 502, secretEchoJson, "blocked", 1, ct).ConfigureAwait(false);
                        return;
                    }

                    bytes = readInbound.Bytes ?? Array.Empty<byte>();
                }

                resp.ContentLength64 = bytes.Length;
                await resp.OutputStream.WriteAsync(bytes, ct).ConfigureAwait(false);
                resp.Close();
                return;
            }

            // H3 + K127 + K130: Streaming SSE inspection with semantic delta reconstruction (OpenAI/Anthropic)
            // and full Secret + Enterprise PII + Custom DLP redaction across multi-delta streams.
            if (isStreaming)
            {
                resp.StatusCode = (int)upstreamResp.StatusCode;
                CopyResponseHeaders(upstreamResp, resp, redactedRespHeaders);
                resp.Headers["X-LockTier-Gateway"] = typeof(LockTierGatewayEngine).Assembly.GetName().Version?.ToString(3) ?? "1.0.7";
                resp.Headers["X-LockTier-Action"] = "streamed-inspected";
                await using var sseStream = await upstreamResp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                using var sseReader = new StreamReader(sseStream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);
                const int maxStreamingSseLineChars = 512 * 1024;
                var boundedSseReader = new BoundedSseLineReader(sseReader);
                var slidingTail = string.Empty;
                var semanticBuffers = new Dictionary<string, string>(StringComparer.Ordinal);
                while (!ct.IsCancellationRequested)
                {
                    var (lineTooLong, line) = await boundedSseReader.ReadLineAsync(maxStreamingSseLineChars, ct).ConfigureAwait(false);
                    if (lineTooLong)
                    {
                        Interlocked.Increment(ref _requestsBlocked);
                        await logOutput.WriteLineAsync(
                            $"[BLOCKED SSE] {req.HttpMethod} {safeLogPath} :: streaming SSE line exceeds {maxStreamingSseLineChars} character cap").ConfigureAwait(false);
                        var tooLargeEvent = Encoding.UTF8.GetBytes(
                            "event: error\ndata: {\"error\":{\"code\":\"locktier_gateway_response_too_large\",\"message\":\"SSE stream line exceeded LockTier Gateway bounded-line cap.\"}}\n\n");
                        await resp.OutputStream.WriteAsync(tooLargeEvent, ct).ConfigureAwait(false);
                        await resp.OutputStream.FlushAsync(ct).ConfigureAwait(false);
                        resp.Close();
                        return;
                    }

                    if (line is null) break;

                    var outLine = line;
                    var deltaRedactedInPlace = false;
                    var deltaParts = ExtractAndOptionallyRedactSseDelta(
                        line,
                        redact: _redactSecrets,
                        rawPath,
                        out var rewrittenLine,
                        out var deltaHadFindings,
                        out var deltaSecretsRedacted);

                    if (_redactSecrets && deltaHadFindings && rewrittenLine is not null)
                    {
                        outLine = rewrittenLine;
                        deltaRedactedInPlace = true;
                        if (deltaSecretsRedacted > 0)
                        {
                            Interlocked.Add(ref _secretsRedacted, deltaSecretsRedacted);
                        }
                    }

                    // Check each reconstructed semantic delta field separately (K127): filler in
                    // reasoning/tool fields or other vendors' fields cannot evict a split secret.
                    var semanticParts = 0;
                    foreach (var (deltaField, deltaValue) in deltaParts)
                    {
                        if (semanticParts++ >= 128)
                        {
                            break;
                        }

                        if (semanticBuffers.Count >= 64 && !semanticBuffers.ContainsKey(deltaField))
                        {
                            continue;
                        }

                        var buffered = (semanticBuffers.TryGetValue(deltaField, out var priorDelta) ? priorDelta : string.Empty) + deltaValue;
                        if (buffered.Length > 4096)
                        {
                            buffered = buffered[^4096..];
                        }

                        semanticBuffers[deltaField] = buffered;
                        if (string.IsNullOrEmpty(buffered))
                        {
                            continue;
                        }

                        var semanticCheck = InspectInboundResponse(buffered, $"sse-semantic:{rawPath}:{deltaField}");
                        var semanticHit = semanticCheck.Blocked ||
                            (_redactSecrets && !deltaRedactedInPlace && semanticCheck.Findings.Count > 0) ||
                            ContainsInjectedSecret(buffered, injectedSecrets, decodeTransforms: true);
                        if (semanticHit)
                        {
                            Interlocked.Increment(ref _requestsBlocked);
                            await logOutput.WriteLineAsync($"[BLOCKED SSE SPLIT] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", semanticCheck.Findings)}").ConfigureAwait(false);
                            var errEvent = Encoding.UTF8.GetBytes("event: error\ndata: {\"error\":{\"code\":\"locktier_gateway_response_blocked\",\"message\":\"SSE stream terminated by LockTier AI Security Gateway (DLP policy).\"}}\n\n");
                            await resp.OutputStream.WriteAsync(errEvent, ct).ConfigureAwait(false);
                            await resp.OutputStream.FlushAsync(ct).ConfigureAwait(false);
                            resp.Close();
                            return;
                        }
                    }

                    // Inspect the overlap window INCLUDING the current line's payload before forwarding:
                    // checking only the previous tail lets the line that completes a split secret be
                    // delivered to the client before the next read detects it.
                    var stripped = StripSseDataPrefix(outLine);
                    var window = slidingTail + stripped;
                    var chunkCheck = InspectInboundResponse(window, $"sse:{rawPath}");
                    if (chunkCheck.Blocked)
                    {
                        Interlocked.Increment(ref _requestsBlocked);
                        await logOutput.WriteLineAsync($"[BLOCKED SSE] {req.HttpMethod} {safeLogPath} :: {string.Join(" | ", chunkCheck.Findings)}").ConfigureAwait(false);
                        var errEvent = Encoding.UTF8.GetBytes("event: error\ndata: {\"error\":{\"code\":\"locktier_gateway_response_blocked\",\"message\":\"SSE stream terminated by LockTier AI Security Gateway (DLP policy).\"}}\n\n");
                        await resp.OutputStream.WriteAsync(errEvent, ct).ConfigureAwait(false);
                        await resp.OutputStream.FlushAsync(ct).ConfigureAwait(false);
                        resp.Close();
                        return;
                    }

                    if (_redactSecrets && !deltaRedactedInPlace && chunkCheck.SecretsRedacted > 0)
                    {
                        var lineCheck = InspectInboundResponse(outLine, $"sse-line:{rawPath}");
                        outLine = lineCheck.ProcessedBody;
                        stripped = StripSseDataPrefix(outLine);
                        window = slidingTail + stripped;
                        var recheck = InspectInboundResponse(window, $"sse-recheck:{rawPath}");
                        if (string.Equals(_mode, "block", StringComparison.OrdinalIgnoreCase) &&
                            (recheck.Blocked || recheck.SecretsRedacted > 0 || recheck.Findings.Count > 0))
                        {
                            Interlocked.Increment(ref _requestsBlocked);
                            await logOutput.WriteLineAsync($"[BLOCKED SSE SPLIT] {req.HttpMethod} {safeLogPath} :: split secret cannot be safely redacted in place").ConfigureAwait(false);
                            var splitErrEvent = Encoding.UTF8.GetBytes("event: error\ndata: {\"error\":{\"code\":\"locktier_gateway_response_blocked\",\"message\":\"SSE stream terminated by LockTier AI Security Gateway (DLP policy).\"}}\n\n");
                            await resp.OutputStream.WriteAsync(splitErrEvent, ct).ConfigureAwait(false);
                            await resp.OutputStream.FlushAsync(ct).ConfigureAwait(false);
                            resp.Close();
                            return;
                        }
                    }

                    if (ContainsInjectedSecret(window, injectedSecrets, decodeTransforms: true))
                    {
                        // Injected vault secrets echoed in plain or transformed form (JSON escapes,
                        // URL-encoding, Base64, hex, whitespace splits) cannot be scrubbed reliably;
                        // terminate before forwarding the leaking chunk.
                        Interlocked.Increment(ref _requestsBlocked);
                        await logOutput.WriteLineAsync($"[BLOCKED SSE VAULT] {req.HttpMethod} {safeLogPath} :: injected vault secret echo (plain or transformed) across SSE chunks").ConfigureAwait(false);
                        var vaultErrEvent = Encoding.UTF8.GetBytes("event: error\ndata: {\"error\":{\"code\":\"locktier_gateway_response_blocked\",\"message\":\"SSE stream terminated by LockTier AI Security Gateway (DLP policy).\"}}\n\n");
                        await resp.OutputStream.WriteAsync(vaultErrEvent, ct).ConfigureAwait(false);
                        await resp.OutputStream.FlushAsync(ct).ConfigureAwait(false);
                        resp.Close();
                        return;
                    }

                    var lineBytes = Encoding.UTF8.GetBytes(outLine + "\n");
                    await resp.OutputStream.WriteAsync(lineBytes, ct).ConfigureAwait(false);
                    await resp.OutputStream.FlushAsync(ct).ConfigureAwait(false);

                    // Keep a 512-char overlap tail (stripped of "data: " prefixes so split secrets reassemble).
                    slidingTail = (slidingTail + stripped);
                    if (slidingTail.Length > 512)
                    {
                        slidingTail = slidingTail[^512..];
                    }
                }

                resp.Close();
                return;
            }

            // Binary pass-through after outbound & header inspection succeeded
            resp.StatusCode = (int)upstreamResp.StatusCode;
            CopyResponseHeaders(upstreamResp, resp, redactedRespHeaders);
            resp.Headers["X-LockTier-Gateway"] = typeof(LockTierGatewayEngine).Assembly.GetName().Version?.ToString(3) ?? "1.0.7";
            resp.Headers["X-LockTier-Action"] = "streamed";
            await using var stream = await upstreamResp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            await stream.CopyToAsync(resp.OutputStream, ct).ConfigureAwait(false);
            resp.Close();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            await logOutput.WriteLineAsync($"[GATEWAY ERROR] {ex.Message}").ConfigureAwait(false);
            try
            {
                var errJson = JsonSerializer.Serialize(new
                {
                    error = new
                    {
                        code = "locktier_gateway_upstream_error",
                        message = "Upstream AI endpoint error.",
                    },
                });
                await WriteJsonResponseAsync(resp, 502, errJson, "error", 0, CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                // Client disconnected
            }
        }
    }

    private static async Task<(bool WithinLimit, string Text)> TryReadBoundedTextAsync(
        Stream stream,
        Encoding encoding,
        int maxBytes,
        CancellationToken ct)
    {
        using var ms = new MemoryStream();
        var buffer = new byte[16384];
        var total = 0;
        while (true)
        {
            var read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (read <= 0) break;
            total += read;
            if (total > maxBytes)
            {
                return (false, string.Empty);
            }
            ms.Write(buffer, 0, read);
        }

        return (true, encoding.GetString(ms.GetBuffer(), 0, (int)ms.Length));
    }

    private static List<string> ExtractSseDataJsonPayloads(string body)
    {
        var payloads = new List<string>();
        using var reader = new StringReader(body ?? string.Empty);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var trimmed = line.TrimStart();
            if (!trimmed.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var payload = trimmed[5..].Trim();
            if (payload.Length == 0 || string.Equals(payload, "[DONE]", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            payloads.Add(payload);
        }

        return payloads;
    }

    private static bool ContainsInjectedSecret(
        string? text,
        List<string>? injectedSecrets,
        bool decodeTransforms)
    {
        if (string.IsNullOrEmpty(text) || injectedSecrets is null || injectedSecrets.Count == 0)
        {
            return false;
        }

        var view = decodeTransforms ? BuildNormalizedDlpView(text, out _) : text;
        foreach (var secret in injectedSecrets)
        {
            if (!string.IsNullOrEmpty(secret) && view.Contains(secret, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static bool ResponseHeadersLeakInjectedSecret(HttpResponseMessage response, List<string>? injectedSecrets)
    {
        if (injectedSecrets is null || injectedSecrets.Count == 0)
        {
            return false;
        }

        foreach (var header in response.Headers)
        {
            if (ContainsInjectedSecret(string.Join("\n", header.Value), injectedSecrets, decodeTransforms: true))
            {
                return true;
            }
        }

        foreach (var header in response.Content.Headers)
        {
            if (ContainsInjectedSecret(string.Join("\n", header.Value), injectedSecrets, decodeTransforms: true))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsTextLikeContentType(string? contentType)
    {
        if (string.IsNullOrWhiteSpace(contentType)) return true;
        return contentType.Contains("json", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("text/", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("xml", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("yaml", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("multipart/form-data", StringComparison.OrdinalIgnoreCase)
            || contentType.Contains("x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase);
    }

    private bool IsAuthorizedGatewayRequest(HttpListenerRequest req)
    {
        if (string.IsNullOrEmpty(_gatewayAuthToken))
        {
            return true;
        }

        var supplied = req.Headers["X-LockTier-Gateway-Token"];
        if (string.IsNullOrWhiteSpace(supplied))
        {
            var auth = req.Headers["Authorization"];
            if (!string.IsNullOrWhiteSpace(auth) &&
                auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            {
                supplied = auth[7..].Trim();
            }
        }

        if (string.IsNullOrWhiteSpace(supplied))
        {
            return false;
        }

        var expectedBytes = Encoding.UTF8.GetBytes(_gatewayAuthToken);
        var actualBytes = Encoding.UTF8.GetBytes(supplied.Trim());
        return expectedBytes.Length == actualBytes.Length &&
               CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes);
    }

    private static string RedactSecretText(string input, out int count)
    {
        var redacted = 0;
        var current = input;
        foreach (var (name, regex) in RedactablePatterns)
        {
            current = regex.Replace(current, _ =>
            {
                redacted++;
                return $"[LOCKTIER-REDACTED:{name}]";
            });
        }

        count = redacted;
        return current;
    }

    private List<string> InspectResponseHeaders(
        HttpResponseMessage upstreamResp,
        out Dictionary<string, string> redactedOverrides,
        out bool hasUnredactedSecret)
    {
        var findings = new List<string>();
        var overrides = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var residual = false;

        void InspectHeaderCollection(HttpHeaders headers)
        {
            foreach (var h in headers)
            {
                if (HopByHopHeaders.Contains(h.Key) ||
                    string.Equals(h.Key, "Content-Length", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(h.Key, "Date", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(h.Key, "Content-Encoding", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var value = string.Join(", ", h.Value);
                var currentVal = value;
                var normalized = BuildNormalizedDlpView(value, out var hdrBudgetExceeded);
                if (hdrBudgetExceeded)
                {
                    findings.Add($"Response Header DLP ({h.Key}): Normalization budget exceeded (fail-closed)");
                }

                var hits = LocalDataProtectionGuard.ScanText(normalized, $"response-header:{h.Key}");
                if (hits.Count > 0)
                {
                    foreach (var hit in hits)
                    {
                        findings.Add($"Response Header DLP ({h.Key}): {hit.SecretType} ({hit.MaskedPreview})");
                    }

                    if (_redactSecrets)
                    {
                        var cleaned = RedactSecretText(currentVal, out var count);
                        if (count > 0)
                        {
                            Interlocked.Add(ref _secretsRedacted, count);
                            currentVal = cleaned.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                            overrides[h.Key] = currentVal;
                        }
                    }
                }

                // K142: Inspect redirect/link response headers (Location, Content-Location, Refresh, Link)
                // through the same URL threat pipeline (Bloom + protected-domain + phishing heuristic).
                if (UrlInspectHeaderNames.Contains(h.Key))
                {
                    var hdrHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    InspectUrlsInText(normalized, hdrHosts, findings, $"Response Header ({h.Key}) ");
                }

                // K137: Also inspect response headers (including Content-*) with Enterprise PII/Custom DLP rules.
                if (_enableInboundPiiDlp || _customDlpRules.Count > 0)
                {
                    var entHdr = EnterpriseDlpEngine.Inspect(currentVal, _enableInboundPiiDlp, _customDlpRules, _redactSecrets);
                    if (entHdr.Findings.Count > 0)
                    {
                        foreach (var ef in entHdr.Findings)
                        {
                            findings.Add($"Response Header {ef} ({h.Key})");
                        }

                        if (_redactSecrets && entHdr.RedactedCount > 0)
                        {
                            Interlocked.Add(ref _secretsRedacted, entHdr.RedactedCount);
                            currentVal = entHdr.ProcessedText.Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal);
                            overrides[h.Key] = currentVal;
                        }
                    }
                }

                // Post-redaction fail-closed check: a DLP/PII finding that survives redaction in
                // this response header (regex mismatch, budget failure) must block in block mode
                // instead of being returned raw just because redactSecrets is enabled.
                var finalVal = overrides.TryGetValue(h.Key, out var overridden) ? overridden : currentVal;
                var finalNorm = BuildNormalizedDlpView(finalVal, out var finalBudgetExceeded);
                var residualHits = LocalDataProtectionGuard.ScanText(finalNorm, $"response-header:{h.Key}");
                if (residualHits.Count > 0 || hdrBudgetExceeded || finalBudgetExceeded)
                {
                    residual = true;
                }

                if ((_enableInboundPiiDlp || _customDlpRules.Count > 0) &&
                    EnterpriseDlpEngine.Inspect(finalVal, _enableInboundPiiDlp, _customDlpRules, redact: false).Findings.Count > 0)
                {
                    residual = true;
                }
            }
        }

        // K134: Inspect BOTH upstreamResp.Headers AND upstreamResp.Content.Headers (Content-Disposition, Content-Location, etc.).
        InspectHeaderCollection(upstreamResp.Headers);
        if (upstreamResp.Content is not null)
        {
            InspectHeaderCollection(upstreamResp.Content.Headers);
        }

        redactedOverrides = overrides;
        hasUnredactedSecret = residual;
        return findings;
    }

    /// <summary>
    /// K138: Parses outbound request Content-Encoding as an RFC 9110 comma-separated list,
    /// decodes layers in reverse order with a strict 4 MiB cap per layer, and fails closed on
    /// unsupported tokens or undecoded gzip binary data instead of corrupting into UTF-8.
    /// </summary>
    private static async Task<BoundedInboundReadResult> TryReadBoundedOutboundRequestAsync(
        Stream inputStream,
        string contentEncodingHeader,
        Encoding fallbackEncoding,
        int maxBytes,
        CancellationToken ct)
    {
        const int maxEncodingLayers = 4;
        var (rawOk, currentBytes) = await TryReadBoundedBytesAsync(inputStream, maxBytes, ct).ConfigureAwait(false);
        if (!rawOk)
        {
            return new BoundedInboundReadResult(
                false,
                string.Empty,
                "locktier_gateway_payload_too_large",
                $"Request body exceeds LockTier Gateway inspection cap ({maxBytes / (1024 * 1024)} MiB).");
        }

        var encodings = new List<string>();
        if (!string.IsNullOrWhiteSpace(contentEncodingHeader))
        {
            foreach (var part in contentEncodingHeader.Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                var token = part.Trim().ToLowerInvariant();
                if (!string.IsNullOrEmpty(token))
                {
                    encodings.Add(token);
                }
            }
        }

        if (encodings.Count > maxEncodingLayers)
        {
            return new BoundedInboundReadResult(
                false,
                string.Empty,
                "locktier_gateway_encoding_error",
                $"Request exceeds maximum supported Content-Encoding layers ({maxEncodingLayers}).");
        }

        for (var i = encodings.Count - 1; i >= 0; i--)
        {
            var token = encodings[i];
            if (token == "identity")
            {
                continue;
            }

            if (token is not ("gzip" or "x-gzip" or "deflate" or "br"))
            {
                return new BoundedInboundReadResult(
                    false,
                    string.Empty,
                    "locktier_gateway_encoding_error",
                    $"Unsupported request Content-Encoding token '{token}'.");
            }

            try
            {
                if (token == "deflate")
                {
                    // Support both RFC 1950 zlib and RFC 1951 raw deflate.
                    try
                    {
                        using var zMs = new MemoryStream(currentBytes, writable: false);
                        using var zStream = new ZLibStream(zMs, CompressionMode.Decompress, leaveOpen: false);
                        var (zOk, zBytes) = await TryReadBoundedBytesAsync(zStream, maxBytes, ct).ConfigureAwait(false);
                        if (!zOk)
                        {
                            return new BoundedInboundReadResult(
                                false,
                                string.Empty,
                                "locktier_gateway_payload_too_large",
                                $"Decompressed request body exceeds LockTier Gateway inspection cap ({maxBytes / (1024 * 1024)} MiB).");
                        }
                        currentBytes = zBytes;
                        continue;
                    }
                    catch (InvalidDataException)
                    {
                        // Fall back to raw deflate below
                    }
                }

                using var inputMs = new MemoryStream(currentBytes, writable: false);
                using Stream decompressor = token switch
                {
                    "gzip" or "x-gzip" => new GZipStream(inputMs, CompressionMode.Decompress, leaveOpen: false),
                    "deflate" => new DeflateStream(inputMs, CompressionMode.Decompress, leaveOpen: false),
                    "br" => new BrotliStream(inputMs, CompressionMode.Decompress, leaveOpen: false),
                    _ => throw new NotSupportedException(token),
                };

                var (layerOk, decodedBytes) = await TryReadBoundedBytesAsync(decompressor, maxBytes, ct).ConfigureAwait(false);
                if (!layerOk)
                {
                    return new BoundedInboundReadResult(
                        false,
                        string.Empty,
                        "locktier_gateway_payload_too_large",
                        $"Decompressed request body exceeds LockTier Gateway inspection cap ({maxBytes / (1024 * 1024)} MiB).");
                }

                currentBytes = decodedBytes;
            }
            catch (InvalidDataException)
            {
                return new BoundedInboundReadResult(
                    false,
                    string.Empty,
                    "locktier_gateway_encoding_error",
                    $"Corrupt or mismatched request '{token}' Content-Encoding payload.");
            }
        }

        if (currentBytes.Length >= 2 && currentBytes[0] == 0x1F && currentBytes[1] == 0x8B)
        {
            return new BoundedInboundReadResult(
                false,
                string.Empty,
                "locktier_gateway_encoding_error",
                "Request contains undecoded gzip binary data that does not match its Content-Encoding header.");
        }

        var text = currentBytes.Length > 0 && fallbackEncoding != Encoding.UTF8 &&
                   !(currentBytes.Length >= 2 && ((currentBytes[0] == 0xFF && currentBytes[1] == 0xFE) || (currentBytes[0] == 0xFE && currentBytes[1] == 0xFF)))
            ? fallbackEncoding.GetString(currentBytes)
            : DecodeTextBytesSafely(currentBytes);

        return new BoundedInboundReadResult(true, text, string.Empty, string.Empty);
    }

    private static async Task<(bool WithinLimit, string Text)> TryReadBoundedCompressedTextAsync(
        Stream inputStream,
        string contentEncoding,
        Encoding textEncoding,
        int maxBytes,
        CancellationToken ct)
    {
        // Read bounded raw compressed bytes first so we can safely support both zlib-wrapped and raw deflate.
        using var compressed = new MemoryStream();
        var buffer = new byte[16384];
        var rawTotal = 0;
        while (true)
        {
            var read = await inputStream.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (read <= 0) break;
            rawTotal += read;
            if (rawTotal > maxBytes)
            {
                return (false, string.Empty);
            }
            compressed.Write(buffer, 0, read);
        }

        var rawBytes = compressed.ToArray();
        if (contentEncoding == "gzip")
        {
            using var ms = new MemoryStream(rawBytes);
            await using var gz = new GZipStream(ms, CompressionMode.Decompress);
            return await TryReadBoundedTextAsync(gz, textEncoding, maxBytes, ct).ConfigureAwait(false);
        }

        if (contentEncoding == "br")
        {
            using var ms = new MemoryStream(rawBytes);
            await using var br = new BrotliStream(ms, CompressionMode.Decompress);
            return await TryReadBoundedTextAsync(br, textEncoding, maxBytes, ct).ConfigureAwait(false);
        }

        // "deflate": try RFC 1950 zlib stream first, then fall back to RFC 1951 raw deflate.
        try
        {
            using var ms = new MemoryStream(rawBytes);
            await using var zlib = new ZLibStream(ms, CompressionMode.Decompress);
            return await TryReadBoundedTextAsync(zlib, textEncoding, maxBytes, ct).ConfigureAwait(false);
        }
        catch (InvalidDataException)
        {
            using var ms = new MemoryStream(rawBytes);
            await using var rawDeflate = new DeflateStream(ms, CompressionMode.Decompress);
            return await TryReadBoundedTextAsync(rawDeflate, textEncoding, maxBytes, ct).ConfigureAwait(false);
        }
    }

    private static void CopyResponseHeaders(
        HttpResponseMessage upstreamResp,
        HttpListenerResponse resp,
        Dictionary<string, string>? redactedOverrides = null)
    {
        foreach (var h in upstreamResp.Headers)
        {
            if (HopByHopHeaders.Contains(h.Key)) continue;
            var val = redactedOverrides is not null && redactedOverrides.TryGetValue(h.Key, out var clean)
                ? clean
                : string.Join(", ", h.Value);
            try { resp.Headers[h.Key] = val; } catch { }
        }

        foreach (var h in upstreamResp.Content.Headers)
        {
            if (HopByHopHeaders.Contains(h.Key)) continue;
            if (string.Equals(h.Key, "Content-Type", StringComparison.OrdinalIgnoreCase))
            {
                resp.ContentType = string.Join(", ", h.Value);
                continue;
            }
            try { resp.Headers[h.Key] = string.Join(", ", h.Value); } catch { }
        }
    }

    private static async Task WriteJsonResponseAsync(
        HttpListenerResponse resp,
        int statusCode,
        string json,
        string action,
        int findingsCount,
        CancellationToken ct,
        bool suppressBody = false)
    {
        resp.StatusCode = statusCode;
        resp.ContentType = "application/json; charset=utf-8";
        resp.Headers["X-LockTier-Gateway"] = "2.0.0";
        resp.Headers["X-LockTier-Action"] = action;
        resp.Headers["X-LockTier-Findings"] = findingsCount.ToString(System.Globalization.CultureInfo.InvariantCulture);
        if (suppressBody)
        {
            resp.ContentLength64 = 0;
            resp.Close();
            return;
        }

        var bytes = Encoding.UTF8.GetBytes(json);
        resp.ContentLength64 = bytes.Length;
        await resp.OutputStream.WriteAsync(bytes, ct).ConfigureAwait(false);
        resp.Close();
    }

    private List<string> InspectDlpHeaderNames(IEnumerable<string?>? headerNames, string surface)
    {
        var findings = new List<string>();
        if (headerNames is null)
        {
            return findings;
        }

        foreach (var headerName in headerNames)
        {
            if (string.IsNullOrWhiteSpace(headerName))
            {
                continue;
            }

            var normalized = BuildNormalizedDlpView(headerName, out var budgetExceeded);
            if (budgetExceeded)
            {
                findings.Add($"{surface} DLP ({headerName}): Normalization budget exceeded (fail-closed)");
            }

            var hits = LocalDataProtectionGuard.ScanText(normalized, $"{surface}:{headerName}");
            foreach (var hit in hits)
            {
                findings.Add($"{surface} DLP ({headerName}): {hit.SecretType} ({hit.MaskedPreview})");
            }

            var headerPiiActive = surface.Contains("Response", StringComparison.OrdinalIgnoreCase)
                ? _enableInboundPiiDlp
                : _enableOutboundPiiDlp;
            if (headerPiiActive || _customDlpRules.Count > 0)
            {
                var enterprise = EnterpriseDlpEngine.Inspect(headerName, headerPiiActive, _customDlpRules, redact: false);
                foreach (var finding in enterprise.Findings)
                {
                    findings.Add($"{surface} {finding} ({headerName})");
                }
            }
        }

        return findings;
    }

    /// <summary>K54: Strip query string before logging so API keys or tokens in URLs never leak to logs.</summary>
    public static string SanitizePathForLog(string? rawPath)
    {
        if (string.IsNullOrEmpty(rawPath))
        {
            return "/";
        }

        var queryIdx = rawPath.IndexOf('?');
        return queryIdx >= 0 ? rawPath[..queryIdx] : rawPath;
    }

    /// <summary>K53 + K151: Strictly verify Host header targets localhost/loopback to prevent DNS rebinding (fail-closed on empty).</summary>
    public static bool IsLoopbackHostHeader(string? userHostName)
    {
        if (string.IsNullOrWhiteSpace(userHostName))
        {
            return false;
        }

        var host = userHostName.Trim();
        if (host.StartsWith('['))
        {
            var end = host.IndexOf(']');
            host = end > 1 ? host[1..end] : host;
        }
        else
        {
            var colon = host.LastIndexOf(':');
            if (colon > 0)
            {
                host = host[..colon];
            }
        }

        return string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(host, "127.0.0.1", StringComparison.Ordinal) ||
               string.Equals(host, "::1", StringComparison.Ordinal);
    }

    /// <summary>K53: Reject cross-origin browser requests from non-loopback sites.</summary>
    public static bool IsLoopbackOrigin(string origin)
    {
        if (!Uri.TryCreate(origin, UriKind.Absolute, out var uri))
        {
            return false;
        }

        return uri.IsLoopback;
    }

    private sealed record BoundedInboundReadResult(
        bool Success,
        string Text,
        string ErrorCode,
        string ErrorMessage,
        byte[]? Bytes = null);

    /// <summary>
    /// K128 &amp; K129: Reads and explicitly decodes inbound HTTP response bodies layer-by-layer
    /// (gzip, deflate, br, identity) in reverse RFC 9110 order with a strict 4 MiB cap on every
    /// decompressed layer so gzip bombs cannot exhaust RAM or trigger regex timeouts, and layered
    /// or corrupt Content-Encoding headers fail closed instead of corrupting binary bytes into UTF-8.
    /// </summary>
    private static async Task<BoundedInboundReadResult> TryReadBoundedInboundResponseAsync(
        HttpResponseMessage upstreamResp,
        CancellationToken ct)
    {
        const int maxEncodingLayers = 4;

        await using var rawStream = await upstreamResp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        var (rawOk, currentBytes) = await TryReadBoundedBytesAsync(rawStream, MaxInspectedBodyBytes, ct).ConfigureAwait(false);
        if (!rawOk)
        {
            return new BoundedInboundReadResult(
                false,
                string.Empty,
                "locktier_gateway_response_too_large",
                $"Upstream response exceeds LockTier Gateway inspection cap ({MaxInspectedBodyBytes / (1024 * 1024)} MiB).");
        }

        // Parse all Content-Encoding tokens across all header values in order, then decode in reverse.
        var encodings = new List<string>();
        foreach (var enc in upstreamResp.Content.Headers.ContentEncoding)
        {
            if (string.IsNullOrWhiteSpace(enc)) continue;
            foreach (var part in enc.Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                var token = part.Trim().ToLowerInvariant();
                if (!string.IsNullOrEmpty(token))
                {
                    encodings.Add(token);
                }
            }
        }

        if (encodings.Count > maxEncodingLayers)
        {
            return new BoundedInboundReadResult(
                false,
                string.Empty,
                "locktier_gateway_encoding_error",
                $"Upstream response exceeds maximum supported Content-Encoding layers ({maxEncodingLayers}).");
        }

        for (var i = encodings.Count - 1; i >= 0; i--)
        {
            var token = encodings[i];
            if (token == "identity")
            {
                continue;
            }

            if (token is not ("gzip" or "x-gzip" or "deflate" or "br"))
            {
                return new BoundedInboundReadResult(
                    false,
                    string.Empty,
                    "locktier_gateway_encoding_error",
                    $"Unsupported upstream Content-Encoding token '{token}'.");
            }

            try
            {
                using var inputMs = new MemoryStream(currentBytes, writable: false);
                using Stream decompressor = token switch
                {
                    "gzip" or "x-gzip" => new GZipStream(inputMs, CompressionMode.Decompress, leaveOpen: false),
                    "deflate" => new DeflateStream(inputMs, CompressionMode.Decompress, leaveOpen: false),
                    "br" => new BrotliStream(inputMs, CompressionMode.Decompress, leaveOpen: false),
                    _ => throw new NotSupportedException(token),
                };

                var (layerOk, decodedBytes) = await TryReadBoundedBytesAsync(decompressor, MaxInspectedBodyBytes, ct).ConfigureAwait(false);
                if (!layerOk)
                {
                    return new BoundedInboundReadResult(
                        false,
                        string.Empty,
                        "locktier_gateway_response_too_large",
                        $"Decompressed upstream response exceeds LockTier Gateway inspection cap ({MaxInspectedBodyBytes / (1024 * 1024)} MiB).");
                }

                currentBytes = decodedBytes;
            }
            catch (InvalidDataException)
            {
                return new BoundedInboundReadResult(
                    false,
                    string.Empty,
                    "locktier_gateway_encoding_error",
                    $"Corrupt or mismatched upstream '{token}' Content-Encoding payload.");
            }
        }

        // K129: If raw gzip magic bytes (1F 8B) remain after decoding all declared layers (e.g.
        // Content-Encoding: identity or missing layer), fail closed instead of corrupting binary into U+FFFD.
        if (currentBytes.Length >= 2 && currentBytes[0] == 0x1F && currentBytes[1] == 0x8B)
        {
            return new BoundedInboundReadResult(
                false,
                string.Empty,
                "locktier_gateway_encoding_error",
                "Upstream response contains undecoded gzip binary data that does not match its Content-Encoding header.");
        }

        var text = DecodeTextBytesSafely(currentBytes);
        return new BoundedInboundReadResult(true, text, string.Empty, string.Empty, currentBytes);
    }

    private static async Task<(bool Ok, byte[] Bytes)> TryReadBoundedBytesAsync(
        Stream stream,
        int maxBytes,
        CancellationToken ct)
    {
        using var ms = new MemoryStream();
        var buffer = new byte[16 * 1024];
        var total = 0;
        while (true)
        {
            var read = await stream.ReadAsync(buffer, ct).ConfigureAwait(false);
            if (read <= 0)
            {
                break;
            }

            total += read;
            if (total > maxBytes)
            {
                return (false, Array.Empty<byte>());
            }

            ms.Write(buffer, 0, read);
        }

        return (true, ms.ToArray());
    }

    private static string DecodeTextBytesSafely(byte[] bytes)
    {
        if (bytes.Length == 0)
        {
            return string.Empty;
        }

        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        {
            return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        }

        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
        {
            return Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2);
        }

        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
        {
            return Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);
        }

        // Detect BOM-less UTF-16LE/BE (common evasion tested in Part 24)
        if (bytes.Length >= 4 && bytes.Length % 2 == 0)
        {
            var sampleLen = Math.Min(bytes.Length, 128);
            var evenNulls = 0;
            var oddNulls = 0;
            for (var i = 0; i < sampleLen; i += 2)
            {
                if (bytes[i] == 0) evenNulls++;
                if (bytes[i + 1] == 0) oddNulls++;
            }

            var pairs = sampleLen / 2;
            if (oddNulls >= pairs * 0.6 && evenNulls == 0)
            {
                return Encoding.Unicode.GetString(bytes);
            }

            if (evenNulls >= pairs * 0.6 && oddNulls == 0)
            {
                return Encoding.BigEndianUnicode.GetString(bytes);
            }
        }

        return Encoding.UTF8.GetString(bytes);
    }

    /// <summary>
    /// K127 &amp; K130: Parses OpenAI/Anthropic SSE <c>data: {...}</c> events, extracts semantic delta
    /// text (content, reasoning_content, tool_calls[].function.arguments, Anthropic delta.text/partial_json),
    /// and when <paramref name="redact"/> is true applies full Secret + Enterprise PII + Custom DLP
    /// redaction directly onto the JSON string fields with valid JSON escaping.
    /// </summary>
    private static string StripSseDataPrefix(string line) =>
        line.StartsWith("data:", StringComparison.OrdinalIgnoreCase)
            ? line[5..].TrimStart()
            : line;

    private List<(string Field, string Value)> ExtractAndOptionallyRedactSseDelta(
        string sseLine,
        bool redact,
        string rawPath,
        out string? rewrittenLine,
        out bool hadFindings,
        out int secretsRedacted)
    {
        rewrittenLine = null;
        hadFindings = false;
        secretsRedacted = 0;
        var parts = new List<(string Field, string Value)>();

        if (!sseLine.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
        {
            return parts;
        }

        var payload = sseLine[5..].Trim();
        if (string.IsNullOrEmpty(payload) ||
            string.Equals(payload, "[DONE]", StringComparison.OrdinalIgnoreCase) ||
            !payload.StartsWith('{'))
        {
            return parts;
        }

        JsonNode? root;
        try
        {
            root = JsonNode.Parse(payload);
        }
        catch
        {
            return parts;
        }

        if (root is not JsonObject obj)
        {
            return parts;
        }

        var modified = false;
        var localFindings = false;
        var localRedacted = 0;

        string ProcessValue(string val)
        {
            if (!redact || string.IsNullOrEmpty(val))
            {
                return val;
            }

            var check = InspectInboundResponse(val, $"sse-delta:{rawPath}");
            if (check.Findings.Count > 0 || check.SecretsRedacted > 0 || !string.Equals(check.ProcessedBody, val, StringComparison.Ordinal))
            {
                localFindings = true;
                localRedacted += Math.Max(check.SecretsRedacted, check.Findings.Count);
                modified = true;
                return check.ProcessedBody;
            }

            return val;
        }

        // Every string leaf is extracted by its JSON field path so secrets split across SSE deltas in
        // any vendor field (OpenAI content/reasoning/tool arguments, Anthropic thinking, Gemini parts,
        // Cohere, Ollama, Bedrock, or future/custom fields) are reconstructed per field without one
        // field's filler evicting another field's partial secret.
        void Walk(JsonNode? node, string path)
        {
            if (node is JsonObject childObj)
            {
                foreach (var property in childObj.ToList())
                {
                    var childPath = string.IsNullOrEmpty(path) ? property.Key : path + "." + property.Key;
                    if (property.Value is JsonValue leaf && leaf.TryGetValue<string>(out var val))
                    {
                        if (string.IsNullOrEmpty(val))
                        {
                            continue;
                        }

                        var processed = ProcessValue(val);
                        if (!ReferenceEquals(processed, val) && !string.Equals(processed, val, StringComparison.Ordinal))
                        {
                            childObj[property.Key] = processed;
                        }

                        parts.Add((childPath, processed));
                    }
                    else
                    {
                        Walk(property.Value, childPath);
                    }
                }
            }
            else if (node is JsonArray childArray)
            {
                for (var index = 0; index < childArray.Count; index++)
                {
                    var childPath = path + "[" + index.ToString(System.Globalization.CultureInfo.InvariantCulture) + "]";
                    if (childArray[index] is JsonValue leaf && leaf.TryGetValue<string>(out var val))
                    {
                        if (string.IsNullOrEmpty(val))
                        {
                            continue;
                        }

                        var processed = ProcessValue(val);
                        if (!string.Equals(processed, val, StringComparison.Ordinal))
                        {
                            childArray[index] = processed;
                        }

                        parts.Add((childPath, processed));
                    }
                    else
                    {
                        Walk(childArray[index], childPath);
                    }
                }
            }
        }

        Walk(obj, string.Empty);
        hadFindings = localFindings;
        secretsRedacted = localRedacted;
        if (modified)
        {
            rewrittenLine = "data: " + obj.ToJsonString();
        }

        return parts;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_ownsHttp)
        {
            _upstreamHttp.Dispose();
        }
    }

    /// <summary>
    /// Bounded character line reader for streaming SSE responses: enforces a hard per-line
    /// character cap before buffering/scanning/forwarding, unlike StreamReader.ReadLineAsync
    /// which buffers an unbounded line in memory.
    /// </summary>
    private sealed class BoundedSseLineReader(StreamReader reader)
    {
        private readonly char[] _buffer = new char[4096];
        private int _pos;
        private int _len;
        private bool _skipLf;

        public async Task<(bool TooLong, string? Line)> ReadLineAsync(int maxChars, CancellationToken ct)
        {
            var sb = new StringBuilder();
            while (true)
            {
                if (_pos >= _len)
                {
                    _len = await reader.ReadAsync(_buffer.AsMemory(0, _buffer.Length), ct).ConfigureAwait(false);
                    _pos = 0;
                    if (_len == 0)
                    {
                        _skipLf = false;
                        return (false, sb.Length == 0 ? null : sb.ToString());
                    }
                }

                while (_pos < _len)
                {
                    var ch = _buffer[_pos++];
                    if (_skipLf)
                    {
                        _skipLf = false;
                        if (ch == '\n')
                        {
                            continue;
                        }
                    }

                    if (ch == '\r')
                    {
                        _skipLf = true;
                        return (false, sb.ToString());
                    }

                    if (ch == '\n')
                    {
                        return (false, sb.ToString());
                    }

                    if (sb.Length >= maxChars)
                    {
                        return (true, null);
                    }

                    sb.Append(ch);
                }
            }
        }
    }
}
