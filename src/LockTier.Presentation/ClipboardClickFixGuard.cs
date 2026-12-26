// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using System.Text.RegularExpressions;

namespace LockTier.Presentation;

public enum ClipboardVerdict
{
    Clean = 0,
    Warn = 1,
    Block = 2,
}

public sealed record ClipboardInspectionResult(
    ClipboardVerdict Verdict,
    string Category,
    string RuleId,
    string Summary,
    bool ShouldAutoClear,
    int RecommendedClearSeconds,
    string? DetectedAddressType = null);

/// <summary>
/// Layer 10: Cross-platform (Windows, Linux, macOS, CLI) Clipboard &amp; ClickFix Shield.
/// Detects:
/// 1. ClickFix / fake-CAPTCHA clipboard command injection (PowerShell -enc, hidden window IEX,
///    mshta, regsvr32/bitsadmin/rundll32 LOLBins, base64-to-shell pipes, whitespace-padded lures).
/// 2. Crypto-Clipper silent address swaps (EVM, BTC Bech32/Legacy, Tron, Solana) occurring within
///    a rapid window (&lt;= 5s) of copying another address on the same chain.
/// 3. Copied high-risk secrets (PEM private keys, cloud/AI API tokens) with auto-clear guidance.
/// </summary>
public static class ClipboardClickFixGuard
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);
    private const int MaxInspectLength = 16_384;

    private static readonly Regex EvmAddressRegex = new(
        @"^0x[0-9a-fA-F]{40}$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex BtcBech32Regex = new(
        @"^bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{25,87}$",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex BtcLegacyRegex = new(
        @"^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex TronAddressRegex = new(
        @"^T[a-km-zA-HJ-NP-Z1-9]{33}$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex SolanaAddressRegex = new(
        @"^[1-9A-HJ-NP-Za-km-z]{32,44}$",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex HiddenWhitespaceLureRegex = new(
        @"[ \t]{30,}#\s*(?:verify|captcha|human|robot|fix|update|check|confirm)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex[] SecretClipboardPatterns =
    [
        new Regex(@"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----", RegexOptions.Compiled, RegexTimeout),
        new Regex(@"sk-proj-[A-Za-z0-9_-]{20,}", RegexOptions.Compiled, RegexTimeout),
        new Regex(@"sk-ant-[A-Za-z0-9_-]{20,}", RegexOptions.Compiled, RegexTimeout),
        new Regex(@"ghp_[A-Za-z0-9]{30,}", RegexOptions.Compiled, RegexTimeout),
        new Regex(@"github_pat_[A-Za-z0-9_]{30,}", RegexOptions.Compiled, RegexTimeout),
        new Regex(@"AKIA[0-9A-Z]{16}", RegexOptions.Compiled, RegexTimeout),
        new Regex(@"sk_live_[A-Za-z0-9]{20,}", RegexOptions.Compiled, RegexTimeout),
        new Regex(@"xox[baprs]-[A-Za-z0-9-]{20,}", RegexOptions.Compiled, RegexTimeout),
    ];

    private static bool ContainsClipboardSecret(string value)
    {
        foreach (var pattern in SecretClipboardPatterns)
        {
            if (pattern.IsMatch(value))
            {
                return true;
            }
        }

        return false;
    }

    // Narrow grey-zone shape helpers. Shape alone is never enough: the extracted script body
    // must also carry an execution/obfuscation indicator, and prose is only considered when it
    // looks like a ClickFix/InstallFix lure (single-line command start or lure-cue wording).
    private static readonly Regex GreyCommandStartRegex = new(
        @"^(?:[""']?)(?:(?:[A-Za-z]:\\|/)(?:[^\s""']+[\\/])?)?(?:(?:(?:sudo|env|nohup|time|command|exec)\s+(?:-\S+\s+|[A-Za-z_][A-Za-z0-9_]*=\S+\s+)*)|(?:timeout\s+(?:-\S+\s+(?:\S+\s+)?)*\S+\s+))*(?:(?:[A-Za-z]:\\|/)(?:[^\s""']+[\\/])?)?(?:\(\s*)?(?:python[23]?|py|node|perl|ruby|php|lua|deno|bun|osascript|bash|sh|zsh|dash|ksh|fish|powershell|pwsh|cmd|wsl|docker|curl|wget|irm|iwr|iex|invoke-webrequest|invoke-restmethod|invoke-expression|mshta|rundll32|certutil|bitsadmin|regsvr32|wmic|schtasks|msiexec|forfiles|installutil|hh|explorer|pcalua|msdt|wscript|cscript|conhost)\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex GreyLureCueRegex = new(
        @"(?i)\b(?:verify\s+(?:you|that\s+you)\s+are\s+human|human\s+verification|security\s+verification|verification\s+(?:required|needed|failed|id)|captcha|recaptcha|turnstile|are\s+you\s+a\s+robot|not\s+a\s+robot|security\s+check|cloudflare|claude|cursor|clickfix|installfix|press\s+(?:win(?:dows)?\+r|win\+r)|windows\+r|run\s+dialog|paste\s+(?:this|the\s+following|the\s+command|the\s+code|the\s+script)|copy\s+and\s+paste|update\s+(?:required|available)|open\s+(?:powershell|terminal)|to\s+continue)\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex GreyRemoteChainRegex = new(
        @"(?i)(?:\b(?:curl|wget)(?:\.exe)?\b[^\r\n]{0,260}?(?:\|\s*(?:(?:sudo|env)\s+)*(?:/[^\s|]*/)?(?:sh|bash|zsh|dash|ksh|fish|iex|invoke-expression|perl|ruby|php|python[23]?|node|base64|lua|deno|bun)\b|&&[^\r\n]{0,100}?(?:sudo\s+)?\b(?:bash|sh|chmod)\b|;\s*(?:sudo\s+)?(?:bash|sh|chmod)\b)|\b(?:irm|iwr)\b[^\r\n]{0,220}?\|\s*(?:iex|invoke-expression|sh|bash|python[23]?|node|perl|ruby|php)\b|\bbase64\s+(?:-d|--decode)\b[^\r\n]{0,120}?\|\s*(?:sh|bash|zsh|python[23]?|node|perl|ruby|php)\b)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex GreyLolbinSuspiciousRegex = new(
        @"(?i)(?:\bmshta(?:\.exe)?\s+(?:[^\r\n]{0,260}?\.hta\b|\\\\[^\r\n]{1,200}|https?://|javascript:|vbscript:)|\brundll32(?:\.exe)?\s+[^\r\n]{0,120}?(?:javascript:|url\.dll|advpack\.dll|shell32\.dll)|\bcertutil(?:\.exe)?\s+[^\r\n]{0,160}?(?:-urlcache|-decode|-verifyctl|-split|https?://)|\bbitsadmin(?:\.exe)?\s+[^\r\n]{0,160}?(?:/transfer|/addfile|https?://)|\bwmic(?:\.exe)?\s+[^\r\n]{0,80}?process\s+call\s+create\b|\bschtasks(?:\.exe)?\s+[^\r\n]{0,120}?/create\b[^\r\n]{0,200}?(?:powershell|mshta|cmd|wscript|cscript|curl|https?://)|\bmsiexec(?:\.exe)?\s+[^\r\n]{0,80}?(?:https?://|/i\s+https?)|\bregsvr32(?:\.exe)?\s+[^\r\n]{0,160}?(?:scrobj\.dll|/i:https?)|\bforfiles(?:\.exe)?\s+[^\r\n]{0,160}?/c\s+[""']?(?:cmd|powershell)|\binstallutil(?:\.exe)?\s+[^\r\n]{0,160}?(?:https?://|/u\s+https?)|\bhh(?:\.exe)?\s+https?://|\b(?:wscript|cscript)(?:\.exe)?\s+[^\r\n]{0,160}?https?://|\bexplorer(?:\.exe)?\s+ms-msdt:|\bpcalua(?:\.exe)?\s+-a\b|\bmsdt(?:\.exe)?\s+/id\b)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex GreySuspiciousBodyRegex = new(
        @"(?i)(?:\b(?:iex|invoke-expression|invoke-webrequest|invoke-restmethod|irm|iwr|downloadstring|downloadfile|webclient|frombase64|frombase64string|encodedcommand|scriptblock|exec|eval|execsync|execspawn|spawn|spawnsync|subprocess|popen|shell_exec|passthru|proc_open|pcntl_exec|child_process|activexobject|shellexecute|runhtmlapplication|loadstring|file_get_contents|open-uri|lwp|urlopen|urlretrieve|nsurl|urlwithstring|nstask|objc\.import|socket|tcpsocket|xmlhttprequest|net\.connect|curl|wget|bitsadmin|certutil|mshta|rundll32|regsvr32|urllib|base64)\b|\b(?:os|subprocess)\.(?:system|popen|run|call|check_output|popen)\s*\(|\b(?:requests|axios)\.\w+\s*\(|\bfetch\s*\(|\bhttps?\.(?:get|request)\s*\(|(?:-|–|—|―|‒)\s*(?:w\s+(?:hidden|1)|win(?:dow)?(?:style)?\s+(?:hidden|1)|enc|encoded|encodedcommand|ec|en|enco)\b|\bchmod\s+\+x\b|/dev/tcp/|\bmkfifo\b|\bnet\.webclient\b|\bstart-bitstransfer\b|\[char(?:\[\])?\]|['""]\s*\+\s*['""]|![A-Za-z_][A-Za-z0-9_]*![^\r\n]{0,200}https?://|%[A-Za-z_][A-Za-z0-9_]*%[^\r\n]{0,200}https?://)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
        RegexTimeout);

    private static readonly Regex[] GreyInterpreterBodyRegexes =
    [
        new(@"(?i)\b(?:python[23]?|py)\s+[^\r\n]{0,40}?-c\s+['""](?<body>[^\r\n]{1,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\bnode(?:\.exe)?\s+[^\r\n]{0,40}?(?:--eval|-e)\s+['""](?<body>[^\r\n]{1,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\b(?:perl|ruby)(?:\.exe)?\s+[^\r\n]{0,60}?-e\s+['""](?<body>[^\r\n]{1,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\bphp\s+[^\r\n]{0,40}?-r\s+['""](?<body>[^\r\n]{1,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\blua\s+[^\r\n]{0,40}?-e\s+['""](?<body>[^\r\n]{1,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\b(?:deno|bun)\s+(?:eval\s+|-e\s+)['""](?<body>[^\r\n]{1,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\bosascript\s+[^\r\n]{0,70}?-e\s+['""](?<body>[^\r\n]{1,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\b(?:bash|sh|zsh|dash|ksh|fish)\s+-[lc]+\s+['""](?<body>[^\r\n]{1,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b(?<body>[^\r\n]{0,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\bcmd(?:\.exe)?(?<body>[^\r\n]{0,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
        new(@"(?i)\bwsl(?:\.exe)?(?<body>[^\r\n]{0,1400})", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout),
    ];

    private static bool IsSecretAutoClearResult(ClipboardInspectionResult result) =>
        string.Equals(result.RuleId, "clipboard.secret-auto-clear", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(result.RuleId, "clipboard.secret-clipboard", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(result.Category, "privacy:clipboard-secret", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(result.Category, "security:secret-clipboard", StringComparison.OrdinalIgnoreCase);

    private static bool SafeIsMatch(Regex regex, string input)
    {
        try
        {
            return regex.IsMatch(input);
        }
        catch (RegexMatchTimeoutException)
        {
            // First-use JIT/CPU starvation under heavy parallel load can consume the 200 ms budget
            // before the matcher is warm; retry once, then fail closed for this narrow gate.
            try
            {
                return regex.IsMatch(input);
            }
            catch (RegexMatchTimeoutException)
            {
                return false;
            }
        }
    }

    private static Match? SafeMatch(Regex regex, string input)
    {
        try
        {
            return regex.Match(input);
        }
        catch (RegexMatchTimeoutException)
        {
            try
            {
                return regex.Match(input);
            }
            catch (RegexMatchTimeoutException)
            {
                return null;
            }
        }
    }

    private static bool HasSuspiciousShellCandidate(string line)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            return false;
        }

        if (SafeIsMatch(GreyRemoteChainRegex, line) || SafeIsMatch(GreyLolbinSuspiciousRegex, line))
        {
            return true;
        }

        foreach (var regex in GreyInterpreterBodyRegexes)
        {
            var match = SafeMatch(regex, line);
            if (match is { Success: true } && SafeIsMatch(GreySuspiciousBodyRegex, match.Groups["body"].Value))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Builds an inspection-only shell view that removes invisible format/combining characters,
    /// folds compatibility/fullwidth/confusable lookalikes, and folds typographic dashes so
    /// zero-width, fullwidth, mathematical, and homoglyph obfuscation cannot hide commands.
    /// </summary>
    private static string NormalizeShellInspectionText(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return input;
        }

        var sb = new StringBuilder(input.Length);
        foreach (var rune in input.EnumerateRunes())
        {
            var category = Rune.GetUnicodeCategory(rune);
            if (category is UnicodeCategory.Format or UnicodeCategory.Control)
            {
                if (rune.Value is '\t' or '\n' or '\r')
                {
                    sb.Append((char)rune.Value);
                }

                continue;
            }

            if (category is UnicodeCategory.NonSpacingMark or UnicodeCategory.SpacingCombiningMark or UnicodeCategory.EnclosingMark)
            {
                continue;
            }

            sb.Append(rune.ToString());
        }

        var normalized = sb.ToString().Normalize(NormalizationForm.FormKC);
        StringBuilder? folded = null;
        for (var i = 0; i < normalized.Length; i++)
        {
            var ch = normalized[i];
            var mapped = FoldConfusableChar(ch);
            if (mapped != ch)
            {
                folded ??= new StringBuilder(normalized.Length).Append(normalized, 0, i);
                folded.Append(mapped);
            }
            else
            {
                folded?.Append(ch);
            }
        }

        return folded?.ToString() ?? normalized;
    }

    private static char FoldConfusableChar(char ch) => ch switch
    {
        'а' => 'a', 'А' => 'A',
        'е' => 'e', 'Е' => 'E',
        'о' => 'o', 'О' => 'O',
        'р' => 'p', 'Р' => 'P',
        'с' => 'c', 'С' => 'C',
        'у' => 'y', 'У' => 'Y',
        'х' => 'x', 'Х' => 'X',
        'і' => 'i', 'І' => 'I',
        'ј' => 'j', 'Ј' => 'J',
        'ѕ' => 's', 'Ѕ' => 'S',
        'ԁ' => 'd', 'Ԁ' => 'D',
        'һ' => 'h', 'Һ' => 'H',
        'м' => 'm', 'М' => 'M',
        'н' => 'h', 'Н' => 'H',
        'т' => 't', 'Т' => 'T',
        'в' => 'b', 'В' => 'B',
        'к' => 'k', 'К' => 'K',
        'г' => 'r', 'Г' => 'R',
        'α' => 'a', 'Α' => 'A',
        'ε' => 'e', 'Ε' => 'E',
        'ο' => 'o', 'Ο' => 'O',
        'ρ' => 'p', 'Ρ' => 'P',
        'τ' => 't', 'Τ' => 'T',
        'υ' => 'u', 'Υ' => 'U',
        'χ' => 'x', 'Χ' => 'X',
        'ι' => 'i', 'Ι' => 'I',
        'κ' => 'k', 'Κ' => 'K',
        'ν' => 'v', 'Ν' => 'V',
        'ı' => 'i',
        '\u2010' or '\u2011' or '\u2012' or '\u2013' or '\u2014' or '\u2015' or '\u2212' => '-',
        _ => ch,
    };

    /// <summary>
    /// Identifies narrow grey-zone clipboard shell/script candidates that were NOT hard-blocked
    /// deterministically (e.g. novel InstallFix / obfuscated python/node/perl/ruby one-liners,
    /// interpreter pipes, or flagged remote pipes) so Layer 13 Neural AI can verify them with zero
    /// false positives on ordinary prose, URLs, source code, crypto addresses, or API secrets.
    /// </summary>
    public static bool IsGreyZoneShellCandidate(string? clipboardText, ClipboardInspectionResult deterministicResult)
    {
        if (string.IsNullOrWhiteSpace(clipboardText) || deterministicResult is null)
        {
            return false;
        }

        // Never override deterministic Block, crypto-address clean detection, or secret auto-clear.
        if (deterministicResult.Verdict == ClipboardVerdict.Block ||
            deterministicResult.DetectedAddressType is not null ||
            IsSecretAutoClearResult(deterministicResult))
        {
            return false;
        }

        var raw = clipboardText.Trim();
        if (raw.Length == 0 || IsMultiParagraphProseDocument(raw))
        {
            return false;
        }

        if (raw.Length > MaxInspectLength)
        {
            raw = raw[^MaxInspectLength..];
        }

        var normalized = NormalizeShellInspectionText(raw).Trim();
        if (normalized.Length == 0)
        {
            return false;
        }

        var hasNewline = normalized.Contains('\n', StringComparison.Ordinal) || normalized.Contains('\r', StringComparison.Ordinal);
        if (deterministicResult.Verdict == ClipboardVerdict.Warn &&
            string.Equals(deterministicResult.Category, "security:clickfix-pipe", StringComparison.OrdinalIgnoreCase))
        {
            // Direct, single-line remote-pipe commands and lure text wrapping a remote pipe remain
            // eligible; ordinary prose that merely quotes an installer command is not escalated.
            var hasLureCue = SafeIsMatch(GreyLureCueRegex, normalized);
            if (!hasNewline)
            {
                if (normalized.Length is < 14 or > 2048)
                {
                    return false;
                }

                return SafeIsMatch(GreyCommandStartRegex, normalized) ||
                       (hasLureCue && SafeIsMatch(GreyRemoteChainRegex, normalized));
            }

            if (!hasLureCue || normalized.Length > 4096)
            {
                return false;
            }

            foreach (var pipeLine in normalized.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var candidate = pipeLine.Trim('`', '"', '\'').Trim();
                if (candidate.Length is >= 14 and <= 2048 &&
                    SafeIsMatch(GreyCommandStartRegex, candidate) &&
                    SafeIsMatch(GreyRemoteChainRegex, candidate))
                {
                    return true;
                }
            }

            return false;
        }

        if (!hasNewline)
        {
            if (normalized.Length < 14 || normalized.Length > 2048)
            {
                return false;
            }

            if (!SafeIsMatch(GreyCommandStartRegex, normalized) && !SafeIsMatch(GreyLureCueRegex, normalized))
            {
                return false;
            }

            return HasSuspiciousShellCandidate(normalized);
        }

        // Multi-line content is only considered when it reads like a lure (e.g. fake CAPTCHA /
        // fake Claude/Cursor/Cloudflare text) followed by a suspicious one-liner command; ordinary
        // multi-line code, scripts, JSON, YAML, and docs are never escalated.
        if (normalized.Length > 4096 || !SafeIsMatch(GreyLureCueRegex, normalized))
        {
            return false;
        }

        var lines = normalized.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Length > 16)
        {
            return false;
        }

        foreach (var line in lines)
        {
            var candidate = line.Trim('`', '"', '\'').Trim();
            if (candidate.Length < 14 || candidate.Length > 2048)
            {
                continue;
            }

            if (HasSuspiciousShellCandidate(candidate))
            {
                return true;
            }
        }

        return false;
    }

    public static ClipboardInspectionResult Inspect(
        string? clipboardText,
        string? previousClipboardText = null,
        TimeSpan? timeSincePrevious = null,
        bool strictRemotePipeBlock = false)
    {
        if (string.IsNullOrWhiteSpace(clipboardText))
        {
            return new ClipboardInspectionResult(
                ClipboardVerdict.Clean,
                "clean",
                "clipboard.empty",
                "Clipboard is empty.",
                ShouldAutoClear: false,
                RecommendedClearSeconds: 0);
        }

        // Trim BEFORE bounding the inspection window, and inspect both head and tail of oversized
        // clipboards so whitespace/payload padding (or a lure pasted after long padding) cannot hide
        // the command or secret in the truncated middle/outside.
        var fullTrimmed = clipboardText.Trim();
        var surfaces = fullTrimmed.Length <= MaxInspectLength
            ? new[] { fullTrimmed }
            : new[] { fullTrimmed[..MaxInspectLength], fullTrimmed[^MaxInspectLength..] };
        ClipboardInspectionResult? cleanFallback = null;
        foreach (var surface in surfaces)
        {
            var result = InspectSurface(surface, previousClipboardText, timeSincePrevious, strictRemotePipeBlock);
            if (result.Verdict != ClipboardVerdict.Clean)
            {
                return result;
            }

            cleanFallback ??= result;
        }

        return cleanFallback!;
    }

    private static ClipboardInspectionResult InspectSurface(
        string trimmed,
        string? previousClipboardText,
        TimeSpan? timeSincePrevious,
        bool strictRemotePipeBlock)
    {
        // 1. Crypto-Clipper rapid address-swap detection (highest priority when previous address known)
        var currentChain = DetectStandaloneCryptoAddress(trimmed);
        if (currentChain is not null && !string.IsNullOrWhiteSpace(previousClipboardText))
        {
            var prevTrimmed = previousClipboardText.Trim();
            var prevChain = DetectStandaloneCryptoAddress(prevTrimmed);
            var sameChain = string.Equals(currentChain, prevChain, StringComparison.Ordinal) ||
                            IsAmbiguousBtcSolPair(currentChain, prevChain);
            if (sameChain &&
                !string.Equals(StripInvisibleAddress(trimmed), StripInvisibleAddress(prevTrimmed), StringComparison.Ordinal) &&
                (timeSincePrevious is null || timeSincePrevious.Value <= TimeSpan.FromSeconds(5)))
            {
                return new ClipboardInspectionResult(
                    ClipboardVerdict.Block,
                    "security:crypto-clipper",
                    "clipboard.crypto-clipper",
                    $"Possible Crypto-Clipper hijack: {currentChain} address changed unexpectedly in clipboard within {(timeSincePrevious?.TotalSeconds ?? 0):0.0}s.",
                    ShouldAutoClear: true,
                    RecommendedClearSeconds: 0,
                    DetectedAddressType: currentChain);
            }
        }

        // 2. ClickFix / Command-Injection detection via CommandDeobfuscator + lure heuristics.
        // Multi-paragraph natural-language documents (chat transcripts, audit reports, docs)
        // that merely discuss attack syntax inside prose sentences are not Win+R / terminal
        // ClickFix payloads and must never wipe the user's clipboard.
        if (!IsMultiParagraphProseDocument(trimmed))
        {
            // Inspect an obfuscation-folded shell view so zero-width/format/combining characters,
            // fullwidth/mathematical compatibility forms, and Cyrillic/Greek homoglyphs cannot hide
            // a ClickFix payload from deterministic detection. The original text is still used for
            // crypto address and secret handling above/below.
            var shellText = NormalizeShellInspectionText(trimmed);
            var hasUnicodeObfuscation = !string.Equals(shellText, trimmed, StringComparison.Ordinal);
            var normalized = CommandDeobfuscator.NormalizeAndDecode(shellText);
            var hasObfuscation = hasUnicodeObfuscation ||
                                 CommandDeobfuscator.HasShellObfuscation(trimmed) ||
                                 CommandDeobfuscator.HasShellObfuscation(shellText);
            var deobfMatch = CommandDeobfuscator.EvaluateNormalized(normalized, rawCommandLine: shellText);
            if (deobfMatch is not null)
            {
                // Non-privileged 2-command host diagnostics (e.g. `whoami && ipconfig`) should not wipe clipboard.
                if (string.Equals(deobfMatch.Indicator, "ioc:script:artex-recon-chain", StringComparison.Ordinal) &&
                    !hasObfuscation)
                {
                    deobfMatch = null;
                }
            }

            // A plain, unobfuscated HTTP PowerShell web-cmdlet pipe (`irm('http://...') | iex`) is a
            // remote install pipe, not an obfuscated payload: let the dedicated remote-pipe rule below
            // issue the block with the stable clipboard.clickfix.remote-pipe rule id.
            if (deobfMatch is not null &&
                string.Equals(deobfMatch.Indicator, "ioc:script:powershell-deobfuscated-iex", StringComparison.Ordinal) &&
                !hasObfuscation &&
                !IsHiddenOrEncodedPowerShell(normalized) &&
                IsRemoteInstallPipeCommand(normalized, out var insecurePowerShellPipe) &&
                insecurePowerShellPipe)
            {
                deobfMatch = null;
            }

            if (deobfMatch is not null)
            {
                if (string.Equals(deobfMatch.Indicator, "ioc:script:powershell-remote-iex", StringComparison.Ordinal) &&
                    !hasObfuscation &&
                    !strictRemotePipeBlock)
                {
                    return new ClipboardInspectionResult(
                        ClipboardVerdict.Warn,
                        "security:clickfix-pipe",
                        "clipboard.clickfix.remote-pipe",
                        "Remote install pipe copied to clipboard (irm/iwr | iex). Verify the URL before pasting into PowerShell.",
                        ShouldAutoClear: false,
                        RecommendedClearSeconds: 0);
                }

                return new ClipboardInspectionResult(
                    ClipboardVerdict.Block,
                    "security:clickfix",
                    "clipboard.clickfix.deobfuscated",
                    $"ClickFix command payload detected in clipboard: {deobfMatch.Reason}",
                    ShouldAutoClear: true,
                    RecommendedClearSeconds: 0);
            }

            if (IsHardClickFixLureCommand(shellText, normalized))
            {
                return new ClipboardInspectionResult(
                    ClipboardVerdict.Block,
                    "security:clickfix",
                    "clipboard.clickfix.lure",
                    "ClickFix remote execution command detected in clipboard (hidden PowerShell, mshta, certutil, or disguised CAPTCHA lure).",
                    ShouldAutoClear: true,
                    RecommendedClearSeconds: 0);
            }

            if (IsRemoteInstallPipeCommand(normalized, out var usesInsecureHttp))
            {
                // Plain HTTP remote pipe, obfuscated pipe, or Strict mode -> hard BLOCK + auto-clear.
                if (strictRemotePipeBlock || hasObfuscation || usesInsecureHttp)
                {
                    return new ClipboardInspectionResult(
                        ClipboardVerdict.Block,
                        "security:clickfix",
                        "clipboard.clickfix.remote-pipe",
                        usesInsecureHttp
                            ? "Insecure HTTP remote install pipe detected in clipboard (curl/wget | sh or irm | iex over plain HTTP)."
                            : "Remote install pipe blocked by strict Clipboard Shield policy (curl/wget | sh or irm | iex).",
                        ShouldAutoClear: true,
                        RecommendedClearSeconds: 0);
                }

                // Default developer-friendly behavior: flag unobfuscated HTTPS installer pipes (e.g. Homebrew,
                // Rustup, Docker, Scoop, LockTier) as amber FLAGGED without silently wiping the clipboard.
                return new ClipboardInspectionResult(
                    ClipboardVerdict.Warn,
                    "security:clickfix-pipe",
                    "clipboard.clickfix.remote-pipe",
                    "Remote HTTPS install pipe copied to clipboard (curl/wget | bash or irm | iex). Verify the source URL before pasting.",
                    ShouldAutoClear: false,
                    RecommendedClearSeconds: 0);
            }
        }

        // 3. High-risk secret in clipboard -> warn & recommend short auto-clear
        if (ContainsClipboardSecret(trimmed))
        {
            return new ClipboardInspectionResult(
                ClipboardVerdict.Warn,
                "privacy:clipboard-secret",
                "clipboard.secret-auto-clear",
                "Sensitive API token or private key detected in clipboard. Recommend auto-clearing after 45 seconds.",
                ShouldAutoClear: true,
                RecommendedClearSeconds: 45);
        }

        return new ClipboardInspectionResult(
            ClipboardVerdict.Clean,
            "clean",
            "clipboard.clean",
            currentChain is not null
                ? $"Clean ({currentChain} address observed; watching for silent clipper swaps)."
                : "Clipboard content appears clean.",
            ShouldAutoClear: false,
            RecommendedClearSeconds: 0,
            DetectedAddressType: currentChain);
    }

    private static bool IsMultiParagraphProseDocument(string trimmed)
    {
        if (string.IsNullOrWhiteSpace(trimmed) || trimmed.Length < 600)
        {
            return false;
        }

        if (SafeIsMatch(HiddenWhitespaceLureRegex, trimmed))
        {
            return false;
        }

        var lines = trimmed.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        var nonEmptyCount = 0;
        var proseLineCount = 0;
        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            nonEmptyCount++;
            // Never exempt a document if any standalone line begins with a suspicious ClickFix shell/LOLBin command.
            var normalizedLine = NormalizeShellInspectionText(line);
            if (SafeIsMatch(GreyCommandStartRegex, normalizedLine) && HasSuspiciousShellCandidate(normalizedLine))
            {
                return false;
            }

            // Natural-language prose/report/table line: multiple words with normal spacing, not a shell one-liner.
            var wordCount = line.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length;
            if (wordCount >= 4 && !SafeIsMatch(GreyCommandStartRegex, normalizedLine))
            {
                proseLineCount++;
            }
        }

        return nonEmptyCount >= 8 && proseLineCount * 10 >= nonEmptyCount * 6;
    }

    private static bool IsAmbiguousBtcSolPair(string? currentChain, string? previousChain) =>
        (string.Equals(currentChain, "BTC-Legacy", StringComparison.Ordinal) || string.Equals(currentChain, "SOL", StringComparison.Ordinal)) &&
        (string.Equals(previousChain, "BTC-Legacy", StringComparison.Ordinal) || string.Equals(previousChain, "SOL", StringComparison.Ordinal));

    private static string StripInvisibleAddress(string value)
    {
        var sb = new System.Text.StringBuilder(value.Length);
        foreach (var ch in value)
        {
            var category = char.GetUnicodeCategory(ch);
            if (category is System.Globalization.UnicodeCategory.Format or System.Globalization.UnicodeCategory.Control)
            {
                continue;
            }

            sb.Append(ch);
        }

        return sb.ToString();
    }

    public static string? DetectStandaloneCryptoAddress(string? candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate))
        {
            return null;
        }

        var t = StripInvisibleAddress(candidate.Trim());
        if (t.Length < 26 || t.Length > 92 || t.Any(char.IsWhiteSpace))
        {
            return null;
        }

        if (EvmAddressRegex.IsMatch(t))
        {
            return "EVM";
        }

        if (BtcBech32Regex.IsMatch(t))
        {
            return "BTC-Bech32";
        }

        if (TronAddressRegex.IsMatch(t) && HasMixedBase58Entropy(t))
        {
            return "TRON";
        }

        if (BtcLegacyRegex.IsMatch(t) && HasMixedBase58Entropy(t))
        {
            return "BTC-Legacy";
        }

        if (t.Length is >= 32 and <= 44 && SolanaAddressRegex.IsMatch(t) && HasMixedBase58Entropy(t))
        {
            return "SOL";
        }

        return null;
    }

    private static bool HasMixedBase58Entropy(string value)
    {
        bool hasDigit = false, hasUpper = false, hasLower = false;
        foreach (var ch in value)
        {
            if (char.IsDigit(ch)) hasDigit = true;
            else if (char.IsUpper(ch)) hasUpper = true;
            else if (char.IsLower(ch)) hasLower = true;
            if (hasDigit && hasUpper && hasLower) return true;
        }
        return false;
    }

    private static bool IsHardClickFixLureCommand(string raw, string normalizedLower)
    {
        var spaced = Regex.Replace(normalizedLower, @"\s+", " ", RegexOptions.None, RegexTimeout).Trim();
        var hasHttp = spaced.Contains("http://", StringComparison.Ordinal) || spaced.Contains("https://", StringComparison.Ordinal);
        var hasEncodedCommand = CommandDeobfuscator.HasEncodedCommandOption(spaced);
        var hasIexToken = Regex.IsMatch(spaced, @"(?:^|[;&|(\s'""])iex(?:\s|\(|\)|['"");|&]|$)", RegexOptions.None, RegexTimeout);

        // Classic ClickFix whitespace-padded CAPTCHA comment hiding the payload in Win+R
        if (HiddenWhitespaceLureRegex.IsMatch(raw) &&
            (spaced.Contains("powershell", StringComparison.Ordinal) ||
             spaced.Contains("pwsh", StringComparison.Ordinal) ||
             spaced.Contains("mshta", StringComparison.Ordinal) ||
             spaced.Contains("cmd ", StringComparison.Ordinal) ||
             spaced.Contains("curl ", StringComparison.Ordinal) ||
             spaced.Contains("wget ", StringComparison.Ordinal) ||
             hasHttp))
        {
            return true;
        }

        // Hidden PowerShell window + remote fetch, encoded command, or expression execution
        var isPowerShellHidden =
            (spaced.Contains("powershell", StringComparison.Ordinal) || spaced.Contains("pwsh", StringComparison.Ordinal)) &&
            (spaced.Contains("-w hidden", StringComparison.Ordinal) ||
             spaced.Contains("-windowstyle hidden", StringComparison.Ordinal) ||
             spaced.Contains("-w 1", StringComparison.Ordinal) ||
             spaced.Contains("-window hidden", StringComparison.Ordinal));
        if (isPowerShellHidden &&
            (hasHttp ||
             hasEncodedCommand ||
             hasIexToken ||
             spaced.Contains("-enc", StringComparison.Ordinal) ||
             spaced.Contains("-ec ", StringComparison.Ordinal) ||
             spaced.Contains("/enc", StringComparison.Ordinal) ||
             spaced.Contains("invoke-expression", StringComparison.Ordinal) ||
             spaced.Contains("irm ", StringComparison.Ordinal) ||
             spaced.Contains("iwr ", StringComparison.Ordinal) ||
             spaced.Contains("frombase64string", StringComparison.Ordinal) ||
             spaced.Contains("downloadstring", StringComparison.Ordinal)))
        {
            return true;
        }

        // Encoded PowerShell (any supported -e/-ec/-en/-enco/-EncodedCommand abbreviation)
        // whose decoded payload performs expression execution or downloads remote code.
        if (hasEncodedCommand &&
            (spaced.Contains("powershell", StringComparison.Ordinal) || spaced.Contains("pwsh", StringComparison.Ordinal)) &&
            (hasIexToken ||
             spaced.Contains("invoke-expression", StringComparison.Ordinal) ||
             spaced.Contains("downloadstring", StringComparison.Ordinal) ||
             spaced.Contains("frombase64", StringComparison.Ordinal) ||
             spaced.Contains("net.webclient", StringComparison.Ordinal) ||
             spaced.Contains("start-bitstransfer", StringComparison.Ordinal) ||
             spaced.Contains("invoke-webrequest", StringComparison.Ordinal) ||
             hasHttp))
        {
            return true;
        }

        // PowerShell -EncodedCommand (any -e/-ec/-en/-enco/-EncodedCommand abbreviation) copied
        // to the clipboard is a high-risk ClickFix carrier regardless of hidden-window flags.
        if (hasEncodedCommand &&
            (spaced.Contains("powershell", StringComparison.Ordinal) || spaced.Contains("pwsh", StringComparison.Ordinal)))
        {
            return true;
        }

        // PowerShell -FromBase64String payloads that feed Invoke-Expression / scriptblock execution.
        if ((spaced.Contains("frombase64string", StringComparison.Ordinal) || spaced.Contains("frombase64", StringComparison.Ordinal)) &&
            (hasIexToken ||
             spaced.Contains("invoke-expression", StringComparison.Ordinal) ||
             spaced.Contains("scriptblock", StringComparison.Ordinal) ||
             spaced.Contains("invokecommand", StringComparison.Ordinal)))
        {
            return true;
        }

        // Direct WebClient.DownloadString(...) | iex (rare in legitimate CLI installers, very common in malware)
        if (spaced.Contains("downloadstring(", StringComparison.Ordinal) &&
            (spaced.Contains("| iex", StringComparison.Ordinal) ||
             spaced.Contains("|iex", StringComparison.Ordinal) ||
             spaced.Contains("invoke-expression", StringComparison.Ordinal) ||
             hasIexToken) &&
            hasHttp)
        {
            return true;
        }

        // Direct mshta remote / script URL / local .hta execution (very common ClickFix payload)
        if (spaced.Contains("mshta", StringComparison.Ordinal) &&
            (hasHttp ||
             spaced.Contains("vbscript:", StringComparison.Ordinal) ||
             spaced.Contains("javascript:", StringComparison.Ordinal) ||
             spaced.Contains(".hta", StringComparison.Ordinal)))
        {
            return true;
        }

        // rundll32 high-risk script/URL/inf execution forms
        if (spaced.Contains("rundll32", StringComparison.Ordinal) &&
            (spaced.Contains("javascript:", StringComparison.Ordinal) ||
             spaced.Contains("advpack.dll,launchinfsection", StringComparison.Ordinal) ||
             spaced.Contains("shell32.dll,shellexec_rundll", StringComparison.Ordinal) ||
             (spaced.Contains("url.dll,fileprotocolhandler", StringComparison.Ordinal) && hasHttp)))
        {
            return true;
        }

        // certutil -urlcache -f http... (LOLBin downloader)
        if (spaced.Contains("certutil", StringComparison.Ordinal) &&
            spaced.Contains("urlcache", StringComparison.Ordinal) &&
            hasHttp)
        {
            return true;
        }

        return false;
    }

    private static bool IsHiddenOrEncodedPowerShell(string normalizedLower) =>
        normalizedLower.Contains("-w hidden", StringComparison.Ordinal) ||
        normalizedLower.Contains("-windowstyle hidden", StringComparison.Ordinal) ||
        normalizedLower.Contains("-w 1", StringComparison.Ordinal) ||
        normalizedLower.Contains("-window hidden", StringComparison.Ordinal) ||
        normalizedLower.Contains("frombase64string", StringComparison.Ordinal) ||
        CommandDeobfuscator.HasEncodedCommandOption(normalizedLower);

    private static bool IsRemoteInstallPipeCommand(string normalizedLower, out bool usesInsecureHttp)
    {
        usesInsecureHttp = false;
        var spaced = Regex.Replace(normalizedLower, @"\s+", " ", RegexOptions.None, RegexTimeout).Trim();
        var hasPlainHttp = spaced.Contains("http://", StringComparison.Ordinal);
        var hasHttps = spaced.Contains("https://", StringComparison.Ordinal);
        if (!hasPlainHttp && !hasHttps)
        {
            return false;
        }

        // PowerShell download-and-execute chain without an explicit hidden/encoded prefix.
        var isPsDownload = CommandDeobfuscator.HasPowerShellWebCmdlet(spaced);
        var isExpressionExec = spaced.Contains("| iex", StringComparison.Ordinal) ||
                               spaced.Contains("|iex", StringComparison.Ordinal) ||
                               spaced.Contains("invoke-expression", StringComparison.Ordinal) ||
                               Regex.IsMatch(spaced, @"(?:^|[;&|(\s'""])iex(?:\s|\(|\)|['"");|&]|$)", RegexOptions.None, RegexTimeout);
        if (isPsDownload && isExpressionExec)
        {
            usesInsecureHttp = hasPlainHttp;
            return true;
        }

        // Remote script piped into a shell: curl/wget ... | sh/bash, curl ... | /bin/bash,
        // sudo/env/zsh variants, or shell command substitution: bash -c "$(curl ...)".
        var isPosixDownload =
            ContainsCommandToken(spaced, "curl") ||
            ContainsCommandToken(spaced, "wget");
        var pipesToShell = HasShellPipelineTarget(spaced) ||
                           HasShellCommandSubstitution(spaced);
        if (isPosixDownload && pipesToShell)
        {
            usesInsecureHttp = hasPlainHttp;
            return true;
        }

        return false;
    }

    private static readonly string[] PipeTargetExecutableNames =
    [
        "sh", "bash", "zsh", "dash", "ksh", "fish", "ash",
        "python", "python2", "python3", "py", "perl", "ruby", "php", "node", "lua", "deno", "bun",
    ];
    private static readonly string[] ShellWrapperNames =
    [
        "sudo", "doas", "pkexec", "runuser", "env", "command", "exec", "nohup",
        "time", "timeout", "nice", "setsid", "ionice", "stdbuf", "chrt", "taskset", "busybox",
    ];

    // Options of shell wrappers that consume the following token as their argument
    // (e.g. `sudo -u root bash`, `env -u FOO bash`, `nice -n 10 bash`, `timeout -s KILL 10 bash`).
    // Note: segment is lowercased before scanning, so flags like `-e` (sudo -E) and `-i` (env -i)
    // must NOT be treated as value-taking options.
    private static readonly HashSet<string> ShellWrapperOptionsWithArguments = new(StringComparer.OrdinalIgnoreCase)
    {
        "-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt", "-c", "--close-from",
        "-d", "--chdir", "-r", "--role", "-t", "--type", "--other-user", "--command-timeout",
        "--chroot", "--unset", "-a", "-f", "--format", "-o", "--output",
        "-n", "--adjustment", "-k", "--kill-after", "-s", "--signal",
        "--class", "--classdata", "--cpu-list", "--input", "--error",
    };

    private static bool ContainsCommandToken(string spaced, string name)
    {
        foreach (var candidate in new[] { name, name + ".exe" })
        {
            var search = 0;
            while ((search = spaced.IndexOf(candidate, search, StringComparison.Ordinal)) >= 0)
            {
                var beforeOk = search == 0 ||
                               !(char.IsLetterOrDigit(spaced[search - 1]) || spaced[search - 1] is '_' or '-');
                var end = search + candidate.Length;
                var afterOk = end == spaced.Length || char.IsWhiteSpace(spaced[end]);
                if (beforeOk && afterOk)
                {
                    return true;
                }

                search += candidate.Length;
            }
        }

        return false;
    }

    private static bool HasShellPipelineTarget(string spaced)
    {
        var search = 0;
        while ((search = spaced.IndexOf('|', search)) >= 0)
        {
            var pos = search + 1;
            while (pos < spaced.Length && spaced[pos] is '|' or '&')
            {
                pos++;
            }

            if (pos < spaced.Length && SegmentStartsWithShell(spaced[pos..Math.Min(spaced.Length, pos + 180)]))
            {
                return true;
            }

            search++;
        }

        return false;
    }

    private static bool SegmentStartsWithShell(string segment)
    {
        var pos = 0;
        var skipNextOptionValue = false;
        var skipNextWrapperPositional = false;
        var inWrapper = false;
        for (var tokenIndex = 0; tokenIndex < 12 && pos < segment.Length; tokenIndex++)
        {
            while (pos < segment.Length && char.IsWhiteSpace(segment[pos]))
            {
                pos++;
            }

            if (pos >= segment.Length || segment[pos] is ';' or '|' or '&')
            {
                return false;
            }

            var start = pos;
            while (pos < segment.Length && !char.IsWhiteSpace(segment[pos]) && segment[pos] is not (';' or '|' or '&'))
            {
                pos++;
            }

            var token = segment[start..pos].Trim('"', '\'', '(', ')');
            if (token.Length == 0 || IsEnvironmentAssignment(token))
            {
                continue;
            }

            if (skipNextOptionValue)
            {
                skipNextOptionValue = false;
                continue;
            }

            var baseName = token.Replace('\\', '/');
            var slash = baseName.LastIndexOf('/');
            if (slash >= 0)
            {
                baseName = baseName[(slash + 1)..];
            }

            if (baseName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                baseName = baseName[..^4];
            }

            if (token[0] == '-')
            {
                if (!inWrapper)
                {
                    return false;
                }

                if (ShellWrapperOptionsWithArguments.Contains(token))
                {
                    skipNextOptionValue = true;
                }

                continue;
            }

            if (skipNextWrapperPositional)
            {
                skipNextWrapperPositional = false;
                continue;
            }

            if (Array.Exists(ShellWrapperNames, wrapper => string.Equals(wrapper, baseName, StringComparison.OrdinalIgnoreCase)))
            {
                inWrapper = true;
                if (string.Equals(baseName, "timeout", StringComparison.OrdinalIgnoreCase))
                {
                    skipNextWrapperPositional = true;
                }

                continue;
            }

            return Array.Exists(PipeTargetExecutableNames, shell => string.Equals(shell, baseName, StringComparison.OrdinalIgnoreCase));
        }

        return false;
    }

    private static bool IsEnvironmentAssignment(string token)
    {
        var equals = token.IndexOf('=', StringComparison.Ordinal);
        if (equals <= 0)
        {
            return false;
        }

        for (var i = 0; i < equals; i++)
        {
            var ch = token[i];
            if (!(char.IsLetterOrDigit(ch) || ch == '_') || (i == 0 && char.IsDigit(ch)))
            {
                return false;
            }
        }

        return true;
    }

    private static bool HasShellCommandSubstitution(string spaced)
    {
        foreach (var marker in new[] { "$(", "<(" })
        {
            var search = 0;
            while ((search = spaced.IndexOf(marker, search, StringComparison.Ordinal)) >= 0)
            {
                var prefixStart = Math.Max(0, search - 120);
                var prefix = spaced[prefixStart..search];
                if (ContainsShellInvocationToken(prefix))
                {
                    var innerEnd = Math.Min(spaced.Length, search + marker.Length + 180);
                    var inner = spaced[(search + marker.Length)..innerEnd];
                    if (ContainsCommandToken(inner, "curl") || ContainsCommandToken(inner, "wget"))
                    {
                        return true;
                    }
                }

                search += marker.Length;
            }
        }

        return false;
    }

    private static bool ContainsShellInvocationToken(string prefix)
    {
        foreach (var name in new[] { "sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "eval", "source" })
        {
            var search = 0;
            while ((search = prefix.IndexOf(name, search, StringComparison.Ordinal)) >= 0)
            {
                var beforeOk = search == 0 ||
                               !(char.IsLetterOrDigit(prefix[search - 1]) || prefix[search - 1] is '_' or '-');
                var end = search + name.Length;
                var afterOk = end < prefix.Length &&
                              (char.IsWhiteSpace(prefix[end]) || prefix[end] is '(' or '"' or '\'');
                if (beforeOk && afterOk)
                {
                    return true;
                }

                search += name.Length;
            }
        }

        return false;
    }

    /// <summary>
    /// Reads the current OS clipboard text across Windows, macOS, and Linux without requiring UI threads.
    /// </summary>
    public static string? TryReadOsClipboardText()
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                return TryReadWindowsClipboardText();
            }

            if (OperatingSystem.IsMacOS())
            {
                return TryRunClipboardTool("pbpaste", string.Empty);
            }

            if (OperatingSystem.IsLinux())
            {
                return TryRunClipboardTool("wl-paste", "--no-newline")
                    ?? TryRunClipboardTool("xclip", "-o -selection clipboard")
                    ?? TryRunClipboardTool("xsel", "-ob");
            }
        }
        catch
        {
            // Best-effort OS clipboard read
        }

        return null;
    }

    /// <summary>
    /// Clears the current OS clipboard across Windows, macOS, and Linux.
    /// </summary>
    public static bool TryClearOsClipboard()
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                return TryClearWindowsClipboard();
            }

            if (OperatingSystem.IsMacOS())
            {
                return TryRunClipboardWriteTool("pbcopy", string.Empty, string.Empty);
            }

            if (OperatingSystem.IsLinux())
            {
                return TryRunClipboardWriteTool("wl-copy", "--clear", string.Empty)
                    || TryRunClipboardWriteTool("xclip", "-selection clipboard", string.Empty)
                    || TryRunClipboardWriteTool("xsel", "-bc", string.Empty);
            }
        }
        catch
        {
            // Best-effort clear
        }

        return false;
    }

    public static uint GetWindowsClipboardSequenceNumber()
    {
        return OperatingSystem.IsWindows() ? NativeMethods.GetClipboardSequenceNumber() : 0u;
    }

    [SupportedOSPlatform("windows")]
    private static string? TryReadWindowsClipboardText()
    {
        const uint cfUnicodeText = 13;
        if (!NativeMethods.IsClipboardFormatAvailable(cfUnicodeText))
        {
            return null;
        }

        if (!NativeMethods.OpenClipboard(IntPtr.Zero))
        {
            return null;
        }

        try
        {
            var handle = NativeMethods.GetClipboardData(cfUnicodeText);
            if (handle == IntPtr.Zero)
            {
                return null;
            }

            var ptr = NativeMethods.GlobalLock(handle);
            if (ptr == IntPtr.Zero)
            {
                return null;
            }

            try
            {
                return Marshal.PtrToStringUni(ptr);
            }
            finally
            {
                NativeMethods.GlobalUnlock(handle);
            }
        }
        finally
        {
            NativeMethods.CloseClipboard();
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool TryClearWindowsClipboard()
    {
        if (!NativeMethods.OpenClipboard(IntPtr.Zero))
        {
            return false;
        }

        try
        {
            return NativeMethods.EmptyClipboard();
        }
        finally
        {
            NativeMethods.CloseClipboard();
        }
    }

    private static string? TryRunClipboardTool(string fileName, string arguments)
    {
        try
        {
            using var proc = new Process();
            proc.StartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            if (!proc.Start()) return null;
            var output = proc.StandardOutput.ReadToEnd();
            proc.WaitForExit(1500);
            return proc.ExitCode == 0 ? output : null;
        }
        catch
        {
            return null;
        }
    }

    private static bool TryRunClipboardWriteTool(string fileName, string arguments, string stdinText)
    {
        try
        {
            using var proc = new Process();
            proc.StartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            if (!proc.Start()) return false;
            proc.StandardInput.Write(stdinText);
            proc.StandardInput.Close();
            proc.WaitForExit(1500);
            return proc.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    private static class NativeMethods
    {
        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool OpenClipboard(IntPtr hWndNewOwner);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseClipboard();

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool EmptyClipboard();

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool IsClipboardFormatAvailable(uint format);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern IntPtr GetClipboardData(uint uFormat);

        [DllImport("user32.dll")]
        public static extern uint GetClipboardSequenceNumber();

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr GlobalLock(IntPtr hMem);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GlobalUnlock(IntPtr hMem);
    }
}
