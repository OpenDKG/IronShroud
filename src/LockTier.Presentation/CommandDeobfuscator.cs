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
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex PsEncodedCommandOptionRegex = new(
        @"(?:^|\s)(?:[-/]{1,2}|[\u2013\u2014\u2015])(?:ec|e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[""']?[A-Za-z0-9+/=]{4,}",
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex UnixBase64PipeRegex = new(
        @"(?:echo|printf)\s+(?:-[ne]+\s+)?[""']?([A-Za-z0-9+/=]{16,})[""']?\s*\|\s*(?:openssl\s+base64\s+-d|base64\s+(?:-d|-D|--decode))",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex StringConcatRegex = new(
        @"(['""])([A-Za-z0-9_.\-/\\]{1,24})\1\s*\+\s*(['""])([A-Za-z0-9_.\-/\\]{1,24})\3",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex PowerShellVariableAssignmentRegex = new(
        @"\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(['""])([^'""\r\n]{1,64})\2",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex PowerShellVariableReferenceRegex = new(
        @"\$([A-Za-z_][A-Za-z0-9_]*)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex IfsVariableRegex = new(
        @"\$\{IFS\}|\$IFS\b",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex CHexEscapeSequenceRegex = new(
        @"(?:\\x[0-9a-fA-F]{2}){2,}",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex XxdHexPayloadRegex = new(
        @"\b((?:[0-9a-fA-F]{2}){6,})\s*\|\s*xxd\s+-r\s+-p\b",
        RegexOptions.NonBacktracking | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex PhpExecutionSinkRegex = new(
        @"\b(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|create_function)\s*\(",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    // R37: ANSI-C quoted shell strings ($'\x63\x75\x72\x6c ...'), [char[]] array / [char]+[char]
    // concatenation constructed commands, and $env:ComSpec / %COMSPEC% broker references.
    private static readonly Regex AnsiCQuotedRegex = new(
        @"\$'((?:\\.|[^'\\])*)'",
        RegexOptions.Compiled,
        RegexTimeout);

    private static readonly Regex CharArrayExpressionRegex = new(
        @"\[char\[\]\]\s*\(?\s*@?\(?\s*(\d{1,5}(?:\s*,\s*\d{1,5})+)\s*\)?\s*\)?\s*(?:-join\s*(?:''|"")?)?",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex CharConcatExpressionRegex = new(
        @"(?:\[char\]\s*\d{1,5}\s*\+\s*)+\[char\]\s*\d{1,5}",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        RegexTimeout);

    private static readonly Regex CharCodeRegex = new(@"\d{1,5}", RegexOptions.Compiled);

    private static readonly Regex ComSpecReferenceRegex = new(
        @"\$(?:\{env:comspec\}|env:comspec\b)|%comspec%",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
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

        // 1. Strip PowerShell backtick escape obfuscation (e.g., I`n`v`o`k`e-E`x`p`r`e`s`s`i`o`n),
        //    cmd.exe caret obfuscation (e.g., p^o^w^e^r^s^h^e^l^l), and POSIX empty-quote splitting
        //    (e.g., ~/.a""ws/cred""entials or c''at).
        var stripped = StripEscapeObfuscation(working)
            .Replace("\"\"", string.Empty, StringComparison.Ordinal)
            .Replace("''", string.Empty, StringComparison.Ordinal);
        // Resolve simple literal PowerShell variable assignments ($a='who';$b='ami';&$a$b)
        // and Unix ${IFS}/$IFS token splitting before fixed-point string concatenation.
        stripped = ExpandPowerShellVariables(stripped);
        stripped = IfsVariableRegex.Replace(stripped, " ");
        stripped = DecodeAnsiCQuotedSegments(stripped);
        stripped = DecodeCharExpressions(stripped);
        stripped = ComSpecReferenceRegex.Replace(stripped, "cmd.exe");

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

        // 2b. Decode C-style \xNN sequences and `echo <hex> | xxd -r -p` payloads.
        foreach (Match hexEscape in CHexEscapeSequenceRegex.Matches(stripped))
        {
            var decoded = DecodeBackslashHex(hexEscape.Value);
            if (!string.IsNullOrEmpty(decoded))
            {
                sb.Append('\n').Append(decoded);
            }
        }

        foreach (Match xxd in XxdHexPayloadRegex.Matches(stripped))
        {
            var decoded = DecodePlainHex(xxd.Groups[1].Value);
            if (!string.IsNullOrEmpty(decoded))
            {
                sb.Append('\n').Append(decoded);
            }
        }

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
    /// Returns true when the raw command contains shell/PowerShell obfuscation tricks
    /// (backticks, cmd carets, empty-quote splitting, ANSI-C quoting, char-array joins,
    /// inline hex escapes, PowerShell variable-concatenation evasion, or encoded command flags).
    /// </summary>
    public static bool HasShellObfuscation(string? rawCommandLine)
    {
        if (string.IsNullOrWhiteSpace(rawCommandLine))
        {
            return false;
        }

        var working = rawCommandLine.Trim();
        if (working.Contains('`', StringComparison.Ordinal) ||
            working.Contains('^', StringComparison.Ordinal) ||
            working.Contains("\"\"", StringComparison.Ordinal) ||
            working.Contains("''", StringComparison.Ordinal) ||
            AnsiCQuotedRegex.IsMatch(working) ||
            CharArrayExpressionRegex.IsMatch(working) ||
            CharConcatExpressionRegex.IsMatch(working) ||
            CHexEscapeSequenceRegex.IsMatch(working) ||
            XxdHexPayloadRegex.IsMatch(working) ||
            StringConcatRegex.IsMatch(working) ||
            PowerShellVariableAssignmentRegex.IsMatch(working) ||
            IfsVariableRegex.IsMatch(working) ||
            HasEncodedCommandOption(working) ||
            UnixBase64PipeRegex.IsMatch(working))
        {
            return true;
        }

        return false;
    }

    /// <summary>
    /// Evaluates cross-platform LOLBin, reverse-shell, and deobfuscated payload patterns that
    /// evade simple literal substring lists.
    /// </summary>
    public static LocalHeuristicMatch? EvaluateNormalized(
        string normalizedLower,
        string? processName = null,
        string? rawCommandLine = null)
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
             normalizedLower.Contains("dup2(", StringComparison.Ordinal)) ||
            // R37: Perl / Ruby / Python pty one-liner reverse shells and nc/ncat -e shells.
            (normalizedLower.Contains("use socket", StringComparison.Ordinal) &&
             (normalizedLower.Contains("sockaddr_in", StringComparison.Ordinal) ||
              normalizedLower.Contains("inet_aton", StringComparison.Ordinal)) &&
             (normalizedLower.Contains("exec(", StringComparison.Ordinal) ||
              normalizedLower.Contains("/bin/sh", StringComparison.Ordinal) ||
              normalizedLower.Contains("/bin/bash", StringComparison.Ordinal))) ||
            (normalizedLower.Contains("tcpsocket.open", StringComparison.Ordinal) &&
             (normalizedLower.Contains("exec ", StringComparison.Ordinal) ||
              normalizedLower.Contains("/bin/sh", StringComparison.Ordinal) ||
              normalizedLower.Contains("/bin/bash", StringComparison.Ordinal))) ||
            normalizedLower.Contains("pty.spawn", StringComparison.Ordinal) ||
            ((normalizedLower.Contains("nc ", StringComparison.Ordinal) ||
              normalizedLower.Contains("ncat ", StringComparison.Ordinal)) &&
             normalizedLower.Contains(" -e ", StringComparison.Ordinal)))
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

        // 4. PowerShell download-and-execute (distinguish obfuscated/hidden/raw DownloadString
        //    from plain HTTPS developer one-liners like `irm https://... | iex`)
        var hasPsWebCmdlet = HasPowerShellWebCmdlet(normalizedLower);
        var isPs = normalizedLower.Contains("powershell", StringComparison.Ordinal) ||
                   proc.Contains("powershell", StringComparison.Ordinal) ||
                   proc is "pwsh" or "pwsh.exe" ||
                   hasPsWebCmdlet;
        var hasRawWebClientDownload = normalizedLower.Contains("downloadstring", StringComparison.Ordinal) ||
                                      normalizedLower.Contains("downloadfile", StringComparison.Ordinal);
        var hasPsIex = normalizedLower.Contains("invoke-expression", StringComparison.Ordinal) ||
                       Regex.IsMatch(normalizedLower, @"(?:^|[;&|(\s'""])iex(?:\s|\(|\)|['"");|&]|$)", RegexOptions.None, RegexTimeout);
        if (isPs && (hasRawWebClientDownload || hasPsWebCmdlet) && hasPsIex)
        {
            var isHiddenOrEncoded =
                normalizedLower.Contains("-w hidden", StringComparison.Ordinal) ||
                normalizedLower.Contains("-windowstyle hidden", StringComparison.Ordinal) ||
                normalizedLower.Contains("-w 1", StringComparison.Ordinal) ||
                normalizedLower.Contains("-window hidden", StringComparison.Ordinal) ||
                normalizedLower.Contains("frombase64string", StringComparison.Ordinal) ||
                HasEncodedCommandOption(normalizedLower) ||
                HasShellObfuscation(rawCommandLine);
            var hasPlainHttp = normalizedLower.Contains("http://", StringComparison.Ordinal);

            if (hasRawWebClientDownload || isHiddenOrEncoded || hasPlainHttp || rawCommandLine is null)
            {
                return new LocalHeuristicMatch(
                    "ioc:script:powershell-deobfuscated-iex",
                    "security:malware",
                    "Deobfuscated PowerShell download-and-execute (IEX) chain detected",
                    0.94);
            }

            // Plain, unobfuscated HTTPS `irm/iwr https://... | iex` (e.g. Scoop, uv, installer scripts):
            // surface as a medium-confidence warning (0.80) rather than auto-killing the developer's shell.
            return new LocalHeuristicMatch(
                "ioc:script:powershell-remote-iex",
                "security:malware",
                "Remote HTTPS script piped to PowerShell Invoke-Expression (verify URL before running)",
                0.80);
        }

        // 5. ARTEX / AOF (Agentic Offensive Framework) webshell drop & automated multi-recon chain
        var hasWebshellPayload =
            (normalizedLower.Contains("<?php", StringComparison.Ordinal) &&
             PhpExecutionSinkRegex.IsMatch(normalizedLower)) ||
            (normalizedLower.Contains("<%", StringComparison.Ordinal) &&
             (normalizedLower.Contains("process.start", StringComparison.Ordinal) ||
              normalizedLower.Contains("cmd.exe", StringComparison.Ordinal) ||
              normalizedLower.Contains("getruntime().exec", StringComparison.Ordinal))) ||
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

        var hasChainOperator = normalizedLower.Contains('&', StringComparison.Ordinal) ||
                               normalizedLower.Contains(';', StringComparison.Ordinal) ||
                               normalizedLower.Contains('|', StringComparison.Ordinal) ||
                               normalizedLower.Contains('\n', StringComparison.Ordinal) ||
                               normalizedLower.Contains('\r', StringComparison.Ordinal);
        var reconSignals = 0;
        var hasHighRiskRecon = false;
        if (normalizedLower.Contains("whoami", StringComparison.Ordinal)) reconSignals++;
        if (normalizedLower.Contains("systeminfo", StringComparison.Ordinal) ||
            normalizedLower.Contains("uname -a", StringComparison.Ordinal)) reconSignals++;
        if (normalizedLower.Contains("net user", StringComparison.Ordinal) ||
            normalizedLower.Contains("net localgroup", StringComparison.Ordinal) ||
            normalizedLower.Contains("/etc/passwd", StringComparison.Ordinal))
        {
            reconSignals++;
            if (normalizedLower.Contains("net localgroup", StringComparison.Ordinal))
            {
                hasHighRiskRecon = true;
            }
        }
        if (normalizedLower.Contains("ipconfig", StringComparison.Ordinal) ||
            normalizedLower.Contains("ifconfig", StringComparison.Ordinal) ||
            normalizedLower.Contains("ip addr", StringComparison.Ordinal)) reconSignals++;
        if (normalizedLower.Contains("nltest", StringComparison.Ordinal) ||
            normalizedLower.Contains("cat /etc/shadow", StringComparison.Ordinal))
        {
            reconSignals++;
            hasHighRiskRecon = true;
        }

        var isWebServerContext = proc is "nginx" or "apache2" or "httpd" or "w3wp" or "w3wp.exe" or "php-fpm" or "caddy" or "tomcat";
        var isAutomatedReconChain = hasChainOperator &&
            (reconSignals >= 3 ||
             (reconSignals >= 2 && (hasHighRiskRecon || isWebServerContext || HasShellObfuscation(rawCommandLine))));

        if (hasWebshellPayload || isAutomatedReconChain)
        {
            return new LocalHeuristicMatch(
                "ioc:script:artex-webshell-aof",
                "security:malware",
                "ARTEX/AOF webshell drop or automated recon chain detected",
                0.94);
        }

        // 2-signal non-privileged recon chain (e.g. `whoami; ipconfig`): surface as low/medium
        // advisory signal (0.78, below 0.90 auto-kill threshold) so security telemetry keeps
        // visibility without killing developer terminals or wiping the clipboard.
        if (hasChainOperator && reconSignals >= 2)
        {
            return new LocalHeuristicMatch(
                "ioc:script:artex-recon-chain",
                "security:malware",
                "Chained host-discovery commands detected (advisory — review if unexpected)",
                0.78);
        }

        return null;
    }

    /// <summary>
    /// True when the command line uses any PowerShell.exe/pwsh spelling of -EncodedCommand
    /// (e.g. -e, -ec, -enc, /enc, or typographic-dash prefixes) with a Base64 payload.
    /// </summary>
    public static bool HasEncodedCommandOption(string? commandLine) =>
        !string.IsNullOrWhiteSpace(commandLine) && PsEncodedCommandOptionRegex.IsMatch(commandLine);

    /// <summary>
    /// True when a normalized command invokes PowerShell's web download cmdlets by full name or
    /// IWR/IRM alias, including parenthesized forms such as <c>irm('https://...')</c>.
    /// </summary>
    public static bool HasPowerShellWebCmdlet(string? normalizedLower)
    {
        if (string.IsNullOrEmpty(normalizedLower))
        {
            return false;
        }

        if (normalizedLower.Contains("invoke-webrequest", StringComparison.Ordinal) ||
            normalizedLower.Contains("invoke-restmethod", StringComparison.Ordinal))
        {
            return true;
        }

        foreach (var alias in new[] { "iwr", "irm" })
        {
            var search = 0;
            while ((search = normalizedLower.IndexOf(alias, search, StringComparison.Ordinal)) >= 0)
            {
                var beforeOk = search == 0 || !IsCommandWordChar(normalizedLower[search - 1]);
                var afterPos = search + alias.Length;
                var afterOk = afterPos < normalizedLower.Length &&
                              (char.IsWhiteSpace(normalizedLower[afterPos]) ||
                               normalizedLower[afterPos] is '(' or ')' or '\'' or '"');
                if (beforeOk && afterOk)
                {
                    return true;
                }

                search += alias.Length;
            }
        }

        return false;
    }

    private static bool IsCommandWordChar(char ch) =>
        char.IsLetterOrDigit(ch) || ch is '_' or '-';

    private static string ExpandPowerShellVariables(string input)
    {
        if (!input.Contains('$', StringComparison.Ordinal))
        {
            return input;
        }

        var variables = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match assignment in PowerShellVariableAssignmentRegex.Matches(input))
        {
            variables[assignment.Groups[1].Value] = assignment.Groups[3].Value;
        }

        if (variables.Count == 0)
        {
            return input;
        }

        return PowerShellVariableReferenceRegex.Replace(input, match =>
            variables.TryGetValue(match.Groups[1].Value, out var value) ? value : match.Value);
    }

    private static string DecodeAnsiCQuotedSegments(string input)
    {
        if (!input.Contains("$'", StringComparison.Ordinal))
        {
            return input;
        }

        return AnsiCQuotedRegex.Replace(input, match => DecodeAnsiCEscapes(match.Groups[1].Value));
    }

    private static string DecodeAnsiCEscapes(string value)
    {
        var sb = new StringBuilder(value.Length);
        for (var i = 0; i < value.Length; i++)
        {
            var ch = value[i];
            if (ch != '\\' || i + 1 >= value.Length)
            {
                sb.Append(ch);
                continue;
            }

            var next = value[i + 1];
            if (next is 'x' or 'X')
            {
                if (i + 3 < value.Length &&
                    byte.TryParse(
                        value.AsSpan(i + 2, 2),
                        System.Globalization.NumberStyles.HexNumber,
                        System.Globalization.CultureInfo.InvariantCulture,
                        out var hex) &&
                    hex is >= 0x20 and <= 0x7E)
                {
                    sb.Append((char)hex);
                    i += 3;
                    continue;
                }
            }
            else if (next is 'n' or 'r' or 't')
            {
                sb.Append(next == 'n' ? '\n' : next == 'r' ? '\r' : '\t');
                i++;
                continue;
            }
            else if (next is '\\' or '\'' or '"')
            {
                sb.Append(next);
                i++;
                continue;
            }

            sb.Append(ch);
        }

        return sb.ToString();
    }

    private static string DecodeCharExpressions(string input)
    {
        if (!input.Contains("[char", StringComparison.OrdinalIgnoreCase))
        {
            return input;
        }

        var result = CharArrayExpressionRegex.Replace(input, match => DecodeCharCodes(match.Groups[1].Value));
        return CharConcatExpressionRegex.Replace(result, match => DecodeCharCodes(match.Value));
    }

    private static string DecodeCharCodes(string value)
    {
        var sb = new StringBuilder();
        foreach (Match match in CharCodeRegex.Matches(value))
        {
            if (int.TryParse(
                    match.Value,
                    System.Globalization.NumberStyles.None,
                    System.Globalization.CultureInfo.InvariantCulture,
                    out var code) &&
                code is >= 0x20 and <= 0x7E)
            {
                sb.Append((char)code);
            }
        }

        return sb.Length > 0 ? sb.ToString() : value;
    }

    private static string DecodeBackslashHex(string escaped)
    {
        var sb = new StringBuilder(escaped.Length / 4);
        for (var i = 0; i + 3 < escaped.Length; i += 4)
        {
            if (escaped[i] != '\\' || (escaped[i + 1] != 'x' && escaped[i + 1] != 'X'))
            {
                continue;
            }

            if (byte.TryParse(escaped.AsSpan(i + 2, 2), System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture, out var value) &&
                value is >= 0x20 and <= 0x7E)
            {
                sb.Append((char)value);
            }
        }

        return sb.ToString();
    }

    private static string DecodePlainHex(string hex)
    {
        if (hex.Length < 6 || hex.Length % 2 != 0)
        {
            return string.Empty;
        }

        try
        {
            var bytes = Convert.FromHexString(hex);
            foreach (var b in bytes)
            {
                if (b is < 0x20 or > 0x7E)
                {
                    return string.Empty;
                }
            }

            return Encoding.ASCII.GetString(bytes);
        }
        catch
        {
            return string.Empty;
        }
    }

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
