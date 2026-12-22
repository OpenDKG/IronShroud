// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using System.Text.RegularExpressions;

namespace LockTier.Presentation;

/// <summary>
/// Cross-platform (Windows, Linux, macOS, CLI) shell command normalizer and deobfuscator.
/// Neutralizes trivial evasion tricks before policy/heuristic evaluation:
/// - PowerShell backtick obfuscation (<c>i`e`x</c>, <c>D`ownload`S`tring</c>)
/// - PowerShell/cmd caret and string concatenation (<c>'i'+'e'+'x'</c>, <c>"inv"+"oke"</c>)
/// - PowerShell <c>-enc</c> / <c>-EncodedCommand</c> UTF-16LE Base64 payloads
/// - Unix/macOS/Linux <c>echo &lt;b64&gt; | base64 -d</c> payloads
/// - Order-independent LOLBin and reverse-shell detection across Windows, Linux, and macOS.
/// </summary>
public static class CommandDeobfuscator
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);

    private static readonly Regex PsEncodedCommandRegex = new(
        @"(?:^|\s)(?:[-/]{1,2}|[\u2013\u2014\u2015])(?:ec|e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[""']?([A-Za-z0-9+/=]{16,})[""']?",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex PsEncodedCommandOptionRegex = new(
        @"(?:^|\s)(?:[-/]{1,2}|[\u2013\u2014\u2015])(?:ec|e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[""']?[A-Za-z0-9+/=]{4,}",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex UnixBase64PipeRegex = new(
        @"(?:echo|printf)\s+(?:-[ne]+\s+)?[""']?([A-Za-z0-9+/=]{16,})[""']?\s*\|\s*(?:openssl\s+base64\s+-d|base64\s+(?:-d|-D|--decode))",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex StringConcatRegex = new(
        @"(['""])([A-Za-z0-9_.\-/\\]{1,24})\1\s*\+\s*(['""])([A-Za-z0-9_.\-/\\]{1,24})\3",
        RegexOptions.Compiled,
        RegexTimeout);

    /// <summary>
    /// Returns a normalized lowercase representation of <paramref name="commandLine"/> with
    /// backtick/caret obfuscation stripped, simple string concatenations collapsed, and any
    /// embedded Base64 command payloads decoded and appended for downstream inspection.
    /// </summary>
    public static string NormalizeAndDecode(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return string.Empty;
        }

        var working = commandLine.Trim();

        // 1. Strip PowerShell backtick escape obfuscation (e.g., I`n`v`o`k`e-E`x`p`r`e`s`s`i`o`n)
        //    and cmd.exe caret obfuscation (e.g., p^o^w^e^r^s^h^e^l^l) when adjacent to letters.
        var stripped = StripEscapeObfuscation(working);

        // 2. Collapse simple adjacent string concatenations ('i'+'e'+'x' -> 'iex') up to 4 passes.
        for (var pass = 0; pass < 4; pass++)
        {
            var next = StringConcatRegex.Replace(stripped, m => $"'{m.Groups[2].Value}{m.Groups[4].Value}'");
            if (string.Equals(next, stripped, StringComparison.Ordinal))
            {
                break;
            }
            stripped = next;
        }

        var sb = new StringBuilder(stripped.Length + 128);
        sb.Append(stripped);

        // 3. Decode PowerShell -EncodedCommand (UTF-16LE Base64, fallback UTF-8)
        foreach (Match m in PsEncodedCommandRegex.Matches(working))
        {
            if (TryDecodeBase64Command(m.Groups[1].Value, preferUtf16Le: true, out var decoded))
            {
                sb.Append('\n').Append(StripEscapeObfuscation(decoded));
            }
        }

        // 4. Decode Unix/macOS/Linux `echo <b64> | base64 -d` payloads (UTF-8 Base64)
        foreach (Match m in UnixBase64PipeRegex.Matches(working))
        {
            if (TryDecodeBase64Command(m.Groups[1].Value, preferUtf16Le: false, out var decoded))
            {
                sb.Append('\n').Append(decoded);
            }
        }

        return sb.ToString().ToLowerInvariant();
    }

    /// <summary>
    /// Evaluates cross-platform LOLBin, reverse-shell, and deobfuscated payload patterns that
    /// evade simple literal substring lists.
    /// </summary>
    public static LocalHeuristicMatch? EvaluateNormalized(string normalizedLower, string? processName = null)
    {
        if (string.IsNullOrWhiteSpace(normalizedLower))
        {
            return null;
        }

        var proc = (processName ?? string.Empty).Trim().ToLowerInvariant();

        // 1. Cross-platform reverse shells (Linux/macOS/WSL/Windows bash/python/nc)
        if (normalizedLower.Contains("/dev/tcp/", StringComparison.Ordinal) ||
            normalizedLower.Contains("/dev/udp/", StringComparison.Ordinal) ||
            (normalizedLower.Contains("mkfifo", StringComparison.Ordinal) &&
             (normalizedLower.Contains("nc ", StringComparison.Ordinal) || normalizedLower.Contains("ncat ", StringComparison.Ordinal))) ||
            (normalizedLower.Contains("socket.socket", StringComparison.Ordinal) &&
             normalizedLower.Contains("dup2(", StringComparison.Ordinal)))
        {
            return new LocalHeuristicMatch(
                "ioc:script:reverse-shell",
                "security:malware",
                "Interactive reverse-shell command pattern detected",
                0.95);
        }

        // 2. Order-independent Windows LOLBins (certutil, mshta, regsvr32, bitsadmin, rundll32)
        if ((normalizedLower.Contains("regsvr32", StringComparison.Ordinal) &&
             normalizedLower.Contains("scrobj.dll", StringComparison.Ordinal) &&
             (normalizedLower.Contains("http://", StringComparison.Ordinal) || normalizedLower.Contains("https://", StringComparison.Ordinal))) ||
            (normalizedLower.Contains("bitsadmin", StringComparison.Ordinal) &&
             normalizedLower.Contains("/transfer", StringComparison.Ordinal) &&
             (normalizedLower.Contains("http://", StringComparison.Ordinal) || normalizedLower.Contains("https://", StringComparison.Ordinal))) ||
            (normalizedLower.Contains("rundll32", StringComparison.Ordinal) &&
             normalizedLower.Contains("javascript:", StringComparison.Ordinal)) ||
            (normalizedLower.Contains("mshta", StringComparison.Ordinal) &&
             (normalizedLower.Contains("vbscript:", StringComparison.Ordinal) || normalizedLower.Contains("javascript:", StringComparison.Ordinal))))
        {
            return new LocalHeuristicMatch(
                "ioc:script:lolbin-evasion",
                "security:malware",
                "Order-independent Windows LOLBin payload execution detected",
                0.92);
        }

        // 3. macOS osascript / Linux/macOS base64-pipe-to-shell
        if ((normalizedLower.Contains("osascript", StringComparison.Ordinal) &&
             normalizedLower.Contains("do shell script", StringComparison.Ordinal) &&
             (normalizedLower.Contains("curl ", StringComparison.Ordinal) || normalizedLower.Contains("http://", StringComparison.Ordinal) || normalizedLower.Contains("https://", StringComparison.Ordinal))) ||
            ((normalizedLower.Contains("base64 -d", StringComparison.Ordinal) ||
              normalizedLower.Contains("base64 -D", StringComparison.OrdinalIgnoreCase) ||
              normalizedLower.Contains("base64 --decode", StringComparison.Ordinal)) &&
             HasShellPipe(normalizedLower)))
        {
            return new LocalHeuristicMatch(
                "ioc:script:unix-encoded-shell-pipe",
                "security:malware",
                "Base64-decoded or osascript remote shell execution detected",
                0.93);
        }

        // 4. Deobfuscated PowerShell download-and-execute (catches backtick & string-concat evasion)
        var isPs = normalizedLower.Contains("powershell", StringComparison.Ordinal) ||
                   proc.Contains("powershell", StringComparison.Ordinal) ||
                   proc is "pwsh" or "pwsh.exe";
        if (isPs &&
            (normalizedLower.Contains("downloadstring", StringComparison.Ordinal) ||
             normalizedLower.Contains("downloadfile", StringComparison.Ordinal) ||
             normalizedLower.Contains("invoke-webrequest", StringComparison.Ordinal) ||
             normalizedLower.Contains("invoke-restmethod", StringComparison.Ordinal) ||
             normalizedLower.Contains("iwr ", StringComparison.Ordinal) ||
             normalizedLower.Contains("irm ", StringComparison.Ordinal)) &&
            (normalizedLower.Contains("invoke-expression", StringComparison.Ordinal) ||
             normalizedLower.Contains("iex", StringComparison.Ordinal)))
        {
            return new LocalHeuristicMatch(
                "ioc:script:powershell-deobfuscated-iex",
                "security:malware",
                "Deobfuscated PowerShell download-and-execute (IEX) chain detected",
                0.94);
        }

        // 5. ARTEX / AOF (Agentic Offensive Framework) webshell drop & automated multi-recon chain
        var hasWebshellPayload =
            (normalizedLower.Contains("<?php", StringComparison.Ordinal) &&
             (normalizedLower.Contains("eval(", StringComparison.Ordinal) ||
              normalizedLower.Contains("system(", StringComparison.Ordinal) ||
              normalizedLower.Contains("shell_exec(", StringComparison.Ordinal) ||
              normalizedLower.Contains("passthru(", StringComparison.Ordinal) ||
              normalizedLower.Contains("base64_decode(", StringComparison.Ordinal))) ||
            (normalizedLower.Contains("<%@", StringComparison.Ordinal) &&
             (normalizedLower.Contains("process.start", StringComparison.Ordinal) ||
              normalizedLower.Contains("cmd.exe", StringComparison.Ordinal))) ||
            ((normalizedLower.Contains("/var/www/", StringComparison.Ordinal) ||
              normalizedLower.Contains("\\inetpub\\wwwroot\\", StringComparison.Ordinal) ||
              normalizedLower.Contains("/inetpub/wwwroot/", StringComparison.Ordinal) ||
              normalizedLower.Contains("/wp-content/", StringComparison.Ordinal) ||
              normalizedLower.Contains("\\wp-content\\", StringComparison.Ordinal) ||
              normalizedLower.Contains("/htdocs/", StringComparison.Ordinal)) &&
             (normalizedLower.Contains(".php", StringComparison.Ordinal) ||
              normalizedLower.Contains(".aspx", StringComparison.Ordinal) ||
              normalizedLower.Contains(".jsp", StringComparison.Ordinal)) &&
             (normalizedLower.Contains("curl ", StringComparison.Ordinal) ||
              normalizedLower.Contains("wget ", StringComparison.Ordinal) ||
              normalizedLower.Contains("echo ", StringComparison.Ordinal) ||
              normalizedLower.Contains("printf ", StringComparison.Ordinal) ||
              normalizedLower.Contains("tee ", StringComparison.Ordinal) ||
              normalizedLower.Contains("set-content", StringComparison.Ordinal)));

        var hasChainOperator = normalizedLower.Contains("&&", StringComparison.Ordinal) ||
                               normalizedLower.Contains(';', StringComparison.Ordinal);
        var reconSignals = 0;
        if (normalizedLower.Contains("whoami", StringComparison.Ordinal)) reconSignals++;
        if (normalizedLower.Contains("systeminfo", StringComparison.Ordinal) ||
            normalizedLower.Contains("uname -a", StringComparison.Ordinal)) reconSignals++;
        if (normalizedLower.Contains("net user", StringComparison.Ordinal) ||
            normalizedLower.Contains("net localgroup", StringComparison.Ordinal) ||
            normalizedLower.Contains("/etc/passwd", StringComparison.Ordinal)) reconSignals++;
        if (normalizedLower.Contains("ipconfig", StringComparison.Ordinal) ||
            normalizedLower.Contains("ifconfig", StringComparison.Ordinal) ||
            normalizedLower.Contains("ip addr", StringComparison.Ordinal)) reconSignals++;
        if (normalizedLower.Contains("nltest", StringComparison.Ordinal) ||
            normalizedLower.Contains("cat /etc/shadow", StringComparison.Ordinal)) reconSignals++;

        if (hasWebshellPayload || (hasChainOperator && reconSignals >= 2))
        {
            return new LocalHeuristicMatch(
                "ioc:script:artex-webshell-aof",
                "security:malware",
                "ARTEX/AOF webshell drop or automated recon chain detected",
                0.94);
        }

        return null;
    }

    /// <summary>
    /// True when the command line uses any PowerShell.exe/pwsh spelling of -EncodedCommand
    /// (e.g. -e, -ec, -enc, /enc, or typographic-dash prefixes) with a Base64 payload.
    /// </summary>
    public static bool HasEncodedCommandOption(string? commandLine) =>
        !string.IsNullOrWhiteSpace(commandLine) && PsEncodedCommandOptionRegex.IsMatch(commandLine);

    private static string StripEscapeObfuscation(string input)
    {
        if (!input.Contains('`', StringComparison.Ordinal) && !input.Contains('^', StringComparison.Ordinal))
        {
            return input;
        }

        var sb = new StringBuilder(input.Length);
        for (var i = 0; i < input.Length; i++)
        {
            var ch = input[i];
            if ((ch == '`' || ch == '^') &&
                i + 1 < input.Length &&
                char.IsLetterOrDigit(input[i + 1]))
            {
                // Keep real PowerShell escape sequences (`n, `r, `t) only when preceded by whitespace/quote?
                // For command-token obfuscation, stripping inline ` and ^ before alphanumerics reveals I`E`X -> IEX.
                continue;
            }
            sb.Append(ch);
        }
        return sb.ToString();
    }

    private static bool TryDecodeBase64Command(string b64, bool preferUtf16Le, out string decoded)
    {
        decoded = string.Empty;
        try
        {
            var trimmed = b64.Trim();
            if (trimmed.Length < 16 || trimmed.Length > 16384)
            {
                return false;
            }

            var padded = trimmed.PadRight((trimmed.Length + 3) / 4 * 4, '=');
            var bytes = Convert.FromBase64String(padded);
            if (bytes.Length < 4)
            {
                return false;
            }

            var candidate = preferUtf16Le && bytes.Length % 2 == 0
                ? Encoding.Unicode.GetString(bytes)
                : Encoding.UTF8.GetString(bytes);

            if (preferUtf16Le && !LooksLikePrintableCommand(candidate))
            {
                candidate = Encoding.UTF8.GetString(bytes);
            }

            if (!LooksLikePrintableCommand(candidate))
            {
                return false;
            }

            decoded = candidate.Trim();
            return decoded.Length >= 4;
        }
        catch
        {
            return false;
        }
    }

    private static bool LooksLikePrintableCommand(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return false;
        var printable = 0;
        foreach (var ch in text)
        {
            if (ch is '\r' or '\n' or '\t' || (ch >= 0x20 && ch <= 0x7E))
            {
                printable++;
            }
        }
        return (double)printable / text.Length >= 0.80;
    }

    private static readonly Regex PipeToShellRegex = new(
        @"\|\s*(?:(?:/\S*/)?(?:sudo|env)\s+)*(?:busybox\s+)?(?:/\S*/)?(?:ba|z|da|k|fi|a)?sh\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    public static bool HasShellPipe(string? normalizedLower) =>
        !string.IsNullOrWhiteSpace(normalizedLower) && PipeToShellRegex.IsMatch(normalizedLower);
}
