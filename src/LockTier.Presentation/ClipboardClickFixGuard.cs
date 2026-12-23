// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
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

        // 2. ClickFix / Command-Injection detection via CommandDeobfuscator + lure heuristics
        var normalized = CommandDeobfuscator.NormalizeAndDecode(trimmed);
        var hasObfuscation = CommandDeobfuscator.HasShellObfuscation(trimmed);
        var deobfMatch = CommandDeobfuscator.EvaluateNormalized(normalized, rawCommandLine: trimmed);
        if (deobfMatch is not null)
        {
            // Non-privileged 2-command host diagnostics (e.g. `whoami && ipconfig`) should not wipe clipboard.
            if (string.Equals(deobfMatch.Indicator, "ioc:script:artex-recon-chain", StringComparison.Ordinal) &&
                !hasObfuscation)
            {
                deobfMatch = null;
            }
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

        if (IsHardClickFixLureCommand(trimmed, normalized))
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
             spaced.Contains("-enc", StringComparison.Ordinal) ||
             spaced.Contains("-ec ", StringComparison.Ordinal) ||
             spaced.Contains("-e ", StringComparison.Ordinal) ||
             spaced.Contains("/enc", StringComparison.Ordinal) ||
             spaced.Contains("iex", StringComparison.Ordinal) ||
             spaced.Contains("invoke-expression", StringComparison.Ordinal) ||
             spaced.Contains("irm ", StringComparison.Ordinal) ||
             spaced.Contains("iwr ", StringComparison.Ordinal) ||
             spaced.Contains("frombase64string", StringComparison.Ordinal) ||
             spaced.Contains("downloadstring", StringComparison.Ordinal)))
        {
            return true;
        }

        // Direct WebClient.DownloadString(...) | iex (rare in legitimate CLI installers, very common in malware)
        if (spaced.Contains("downloadstring(", StringComparison.Ordinal) &&
            (spaced.Contains("| iex", StringComparison.Ordinal) ||
             spaced.Contains("|iex", StringComparison.Ordinal) ||
             spaced.Contains("invoke-expression", StringComparison.Ordinal) ||
             Regex.IsMatch(spaced, @"(?:^|[;&|(\s])iex(?:\s|\(|$)", RegexOptions.None, RegexTimeout)) &&
            hasHttp)
        {
            return true;
        }

        // Direct mshta remote / script URL execution (very common ClickFix payload)
        if (spaced.Contains("mshta", StringComparison.Ordinal) &&
            (hasHttp ||
             spaced.Contains("vbscript:", StringComparison.Ordinal) ||
             spaced.Contains("javascript:", StringComparison.Ordinal)))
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

        // PowerShell download-and-execute chain without an explicit hidden/encoded prefix
        var isPsDownload = spaced.Contains("iwr ", StringComparison.Ordinal) ||
                           spaced.Contains("irm ", StringComparison.Ordinal) ||
                           spaced.Contains("invoke-webrequest", StringComparison.Ordinal) ||
                           spaced.Contains("invoke-restmethod", StringComparison.Ordinal);
        var isExpressionExec = spaced.Contains("| iex", StringComparison.Ordinal) ||
                               spaced.Contains("|iex", StringComparison.Ordinal) ||
                               spaced.Contains("invoke-expression", StringComparison.Ordinal) ||
                               Regex.IsMatch(spaced, @"(?:^|[;&|(\s'""])iex(?:\s|\(|['"");|&]|$)", RegexOptions.None, RegexTimeout);
        if (isPsDownload && isExpressionExec)
        {
            usesInsecureHttp = hasPlainHttp;
            return true;
        }

        // Remote script piped into a POSIX shell (curl/wget ... | sh/bash, bash <(curl ...))
        var isPosixDownload = spaced.Contains("curl ", StringComparison.Ordinal) ||
                              spaced.Contains("wget ", StringComparison.Ordinal);
        var pipesToShell = spaced.Contains("| sh", StringComparison.Ordinal) ||
                           spaced.Contains("| bash", StringComparison.Ordinal) ||
                           spaced.Contains("|sh", StringComparison.Ordinal) ||
                           spaced.Contains("|bash", StringComparison.Ordinal) ||
                           spaced.Contains("sh <(curl", StringComparison.Ordinal) ||
                           spaced.Contains("bash <(curl", StringComparison.Ordinal) ||
                           spaced.Contains("sh <(wget", StringComparison.Ordinal) ||
                           spaced.Contains("bash <(wget", StringComparison.Ordinal);
        if (isPosixDownload && pipesToShell)
        {
            usesInsecureHttp = hasPlainHttp;
            return true;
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
