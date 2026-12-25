// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace LockTier.Presentation;

/// <summary>
/// Shared, bounded secret/path redactor for untrusted text that leaves LockTier through SIEM
/// (CEF) and compliance evidence artifacts. Strips Unicode format (BiDi/zero-width) characters,
/// redacts PEM/API keys/JWTs/passwords/Bearer tokens/user-info/home paths/emails/private IPs,
/// and truncates on Unicode scalar boundaries so it can never emit invalid UTF-16.
/// </summary>
internal static class SensitiveTextRedactor
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(100);
    private const int MaxInputRunes = 8192;

    private static readonly (Regex Pattern, string Replacement)[] Rules =
    [
        // PEM / private key blocks, complete or truncated at the slice boundary.
        (new Regex(
            @"-----BEGIN\s*[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]{0,8192}?(?:-----END\s*[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant,
            RegexTimeout), "<PEM_KEY>"),
        (new Regex(
            @"-----BEGIN [A-Z0-9 ]+-----[\s\S]{0,8192}?-----END [A-Z0-9 ]+-----",
            RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant,
            RegexTimeout), "<PEM>"),

        // Well-known API / git / cloud token shapes. No word-boundary anchoring: a secret
        // embedded inside a larger attacker-controlled token must still be redacted.
        (new Regex(
            @"(?:sk-[A-Za-z0-9_-]{8,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|glpat-[A-Za-z0-9_-]{12,}|npm_[A-Za-z0-9]{16,}|pypi-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|ya29\.[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,})",
            RegexOptions.Compiled | RegexOptions.CultureInvariant,
            RegexTimeout), "<SECRET>"),

        // JWT header.payload.signature.
        (new Regex(
            @"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
            RegexOptions.Compiled | RegexOptions.CultureInvariant,
            RegexTimeout), "<JWT>"),

        // Authorization / API-key style headers.
        (new Regex(
            @"(?i)(authorization|proxy-authorization|x-api-key|x-auth-token)\s*[:=]\s*(?:(?:bearer|basic|token|apikey|digest)\s+)?[^\s,;]+",
            RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
            RegexTimeout), "$1: <REDACTED>"),
        (new Regex(
            @"(?i)bearer\s+(?!<)[^\s,;]+",
            RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
            RegexTimeout), "Bearer <REDACTED>"),
        (new Regex(
            @"(?i)basic\s+(?!<)[A-Za-z0-9+/]{8,}={0,2}",
            RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
            RegexTimeout), "Basic <REDACTED>"),

        // URL userinfo: scheme://user:password@host and scheme-relative //user:password@host.
        (new Regex(
            @"(?i)(?<=//)[^/\s""'?#:@]{1,64}:[^/\s""'?#@]{1,128}@",
            RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
            RegexTimeout), "<REDACTED>@"),

        // URL username without a password: https://user@host.
        (new Regex(
            @"(?i)(?<=//)(?!<REDACTED>@)[^/\s""'?#@]{1,64}@",
            RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
            RegexTimeout), "<REDACTED>@"),

        // JSON-style "password": "value" / "api_key": "value".
        (new Regex(
            @"(?i)([""'])([A-Za-z0-9_.-]{0,48}(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|private[_-]?key|credential|auth[_-]?key)[A-Za-z0-9_.-]{0,16})\1\s*:\s*(?:""(?:\\.|[^""\\])*""|'[^']*'|[^\s,;}]+)",
            RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
            RegexTimeout), "\"$2\": \"<REDACTED>\""),

        // key=value / key: value assignments.
        (new Regex(
            @"(?i)([A-Za-z0-9_.-]{0,48}(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|private[_-]?key|credential|auth[_-]?key)[A-Za-z0-9_.-]{0,16})\s*([=:])\s*(?:""[^""]*""|'[^']*'|[^\s,;]+)",
            RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
            RegexTimeout), "$1$2<REDACTED>"),

        // --password value / --api-key value flags.
        (new Regex(
            @"(?i)(?<![\w-])(--?[A-Za-z0-9_-]{0,32}(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|private[_-]?key)[A-Za-z0-9_-]{0,16}\s+)(?:""[^""]*""|'[^']*'|[^\s,;]+)",
            RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
            RegexTimeout), "$1<REDACTED>"),

        // Prose "password is <value>".
        (new Regex(
            @"(?i)(password|passwd|pwd|passphrase)\s+is\s+(?:""[^""]*""|'[^']*'|[^\s,;]+)",
            RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
            RegexTimeout), "$1 is <REDACTED>"),

        // Windows absolute paths (backslash or forward slash), including paths with spaces.
        // Not word-boundary anchored so "prefixC:\Users\x" is still redacted.
        (new Regex(
            @"(?i)[A-Z]:[\\/]+(?:[^\\/\r\n""'<>|:*?]+[\\/]+)*[^\\/\r\n""'<>|:*?\s]*",
            RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
            RegexTimeout), "<PATH>"),

        // UNC paths.
        (new Regex(
            @"\\\\[A-Za-z0-9._-]+\\[^\s""'<>|]+",
            RegexOptions.Compiled | RegexOptions.CultureInvariant,
            RegexTimeout), "<PATH>"),

        // Emails, UUIDs, and private IPv4 literals.
        (new Regex(
            @"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
            RegexOptions.Compiled | RegexOptions.CultureInvariant,
            RegexTimeout), "<EMAIL>"),
        (new Regex(
            @"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
            RegexOptions.Compiled | RegexOptions.CultureInvariant,
            RegexTimeout), "<UUID>"),
        (new Regex(
            @"(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})",
            RegexOptions.Compiled | RegexOptions.CultureInvariant,
            RegexTimeout), "<PRIV_IP>"),
    ];

    // Unix absolute paths, except the path portion of URLs (which contains "://" in the same token).
    private static readonly Regex UnixPathRegex = new(
        @"(?<![:/])/(?:[A-Za-z0-9._@+-]+/)+[A-Za-z0-9._@+~-]*",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        RegexTimeout);

    public static string Redact(string? value, int maxRunes)
    {
        if (string.IsNullOrEmpty(value) || maxRunes <= 0)
        {
            return string.Empty;
        }

        var cleaned = StripFormatCharacters(value);
        string output;
        try
        {
            output = cleaned;
            foreach (var (pattern, replacement) in Rules)
            {
                output = pattern.Replace(output, replacement);
            }

            var pathScanText = output;
            output = UnixPathRegex.Replace(pathScanText, match =>
            {
                var start = match.Index;
                while (start > 0 && !char.IsWhiteSpace(pathScanText[start - 1]) && pathScanText[start - 1] is not ('"' or '\'' or '(' or '[' or '<'))
                {
                    start--;
                }

                var tokenPrefixLength = match.Index - start;
                return tokenPrefixLength >= 3 && pathScanText.AsSpan(start, tokenPrefixLength).Contains("://", StringComparison.Ordinal)
                    ? match.Value
                    : "<PATH>";
            });
        }
        catch (RegexMatchTimeoutException)
        {
            return "<REDACTED>";
        }

        return TruncateRunes(output, maxRunes);
    }

    /// <summary>Removes Unicode Format characters (BiDi/zero-width/BOM/soft hyphen) and maps
    /// Unicode line/paragraph separators to spaces, while keeping ordinary whitespace for callers.</summary>
    public static string StripFormatCharacters(string value, int maxRunes = MaxInputRunes)
    {
        var builder = new StringBuilder(Math.Min(value.Length, maxRunes * 2));
        var count = 0;
        foreach (var rune in value.EnumerateRunes())
        {
            if (count >= maxRunes)
            {
                break;
            }

            count++;
            var category = Rune.GetUnicodeCategory(rune);
            if (category == UnicodeCategory.Format)
            {
                continue;
            }

            if (rune.Value is 0x2028 or 0x2029 or 0x0085)
            {
                builder.Append(' ');
                continue;
            }

            builder.Append(rune.ToString());
        }

        return builder.ToString();
    }

    public static string TruncateRunes(string value, int maxRunes)
    {
        if (string.IsNullOrEmpty(value) || maxRunes <= 0)
        {
            return string.Empty;
        }

        var builder = new StringBuilder(Math.Min(value.Length, maxRunes * 2));
        var count = 0;
        foreach (var rune in value.EnumerateRunes())
        {
            if (count >= maxRunes)
            {
                break;
            }

            builder.Append(rune.ToString());
            count++;
        }

        return builder.ToString();
    }
}
