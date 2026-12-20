// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;

namespace Ironshroud.Presentation;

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

    private static readonly Regex SecretClipboardRegex = new(
        @"(?:-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----|sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{20,})",
        RegexOptions.Compiled,
        RegexTimeout);

    public static ClipboardInspectionResult Inspect(
        string? clipboardText,
        string? previousClipboardText = null,
        TimeSpan? timeSincePrevious = null)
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

        var raw = clipboardText.Length > MaxInspectLength
            ? clipboardText[..MaxInspectLength]
            : clipboardText;
        var trimmed = raw.Trim();

        // 1. Crypto-Clipper rapid address-swap detection (highest priority when previous address known)
        var currentChain = DetectStandaloneCryptoAddress(trimmed);
        if (currentChain is not null && !string.IsNullOrWhiteSpace(previousClipboardText))
        {
            var prevTrimmed = previousClipboardText.Trim();
            var prevChain = DetectStandaloneCryptoAddress(prevTrimmed);
            if (string.Equals(currentChain, prevChain, StringComparison.Ordinal) &&
                !string.Equals(trimmed, prevTrimmed, StringComparison.Ordinal) &&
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
        var deobfMatch = CommandDeobfuscator.EvaluateNormalized(normalized);
        if (deobfMatch is not null)
        {
            return new ClipboardInspectionResult(
                ClipboardVerdict.Block,
                "security:clickfix",
                "clipboard.clickfix.deobfuscated",
                $"ClickFix command payload detected in clipboard: {deobfMatch.Reason}",
                ShouldAutoClear: true,
                RecommendedClearSeconds: 0);
        }

        if (IsClickFixLureCommand(trimmed, normalized))
        {
            return new ClipboardInspectionResult(
                ClipboardVerdict.Block,
                "security:clickfix",
                "clipboard.clickfix.lure",
                "ClickFix remote execution command detected in clipboard (hidden PowerShell, mshta, certutil, or disguised CAPTCHA lure).",
                ShouldAutoClear: true,
                RecommendedClearSeconds: 0);
        }

        // 3. High-risk secret in clipboard -> warn & recommend short auto-clear
        if (SecretClipboardRegex.IsMatch(trimmed))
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

    public static string? DetectStandaloneCryptoAddress(string? candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate))
        {
            return null;
        }

        var t = candidate.Trim();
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

    private static bool IsClickFixLureCommand(string raw, string normalizedLower)
    {
        // Classic ClickFix whitespace-padded CAPTCHA comment hiding the payload in Win+R
        if (HiddenWhitespaceLureRegex.IsMatch(raw) &&
            (normalizedLower.Contains("powershell", StringComparison.Ordinal) ||
             normalizedLower.Contains("mshta", StringComparison.Ordinal) ||
             normalizedLower.Contains("cmd ", StringComparison.Ordinal) ||
             normalizedLower.Contains("curl ", StringComparison.Ordinal) ||
             normalizedLower.Contains("http://", StringComparison.Ordinal) ||
             normalizedLower.Contains("https://", StringComparison.Ordinal)))
        {
            return true;
        }

        // Hidden PowerShell window + remote fetch or encoded command
        if ((normalizedLower.Contains("powershell", StringComparison.Ordinal) ||
             normalizedLower.Contains("pwsh", StringComparison.Ordinal)) &&
            (normalizedLower.Contains("-w hidden", StringComparison.Ordinal) ||
             normalizedLower.Contains("-windowstyle hidden", StringComparison.Ordinal) ||
             normalizedLower.Contains("-w 1", StringComparison.Ordinal)) &&
            (normalizedLower.Contains("http://", StringComparison.Ordinal) ||
             normalizedLower.Contains("https://", StringComparison.Ordinal) ||
             normalizedLower.Contains("-enc", StringComparison.Ordinal) ||
             normalizedLower.Contains("iex", StringComparison.Ordinal) ||
             normalizedLower.Contains("irm ", StringComparison.Ordinal) ||
             normalizedLower.Contains("iwr ", StringComparison.Ordinal)))
        {
            return true;
        }

        // Direct mshta remote URL execution (very common ClickFix payload)
        if (normalizedLower.Contains("mshta", StringComparison.Ordinal) &&
            (normalizedLower.Contains("http://", StringComparison.Ordinal) ||
             normalizedLower.Contains("https://", StringComparison.Ordinal)))
        {
            return true;
        }

        // certutil -urlcache -f http... (LOLBin downloader)
        if (normalizedLower.Contains("certutil", StringComparison.Ordinal) &&
            normalizedLower.Contains("urlcache", StringComparison.Ordinal) &&
            (normalizedLower.Contains("http://", StringComparison.Ordinal) ||
             normalizedLower.Contains("https://", StringComparison.Ordinal)))
        {
            return true;
        }

        // Raw IP pipe-to-shell (curl http://1.2.3.4/... | sh)
        if ((normalizedLower.Contains("curl ", StringComparison.Ordinal) ||
             normalizedLower.Contains("wget ", StringComparison.Ordinal)) &&
            (normalizedLower.Contains("| sh", StringComparison.Ordinal) ||
             normalizedLower.Contains("| bash", StringComparison.Ordinal) ||
             normalizedLower.Contains("|sh", StringComparison.Ordinal) ||
             normalizedLower.Contains("|bash", StringComparison.Ordinal)) &&
            Regex.IsMatch(normalizedLower, @"https?://\d{1,3}(?:\.\d{1,3}){3}[:/]", RegexOptions.None, RegexTimeout))
        {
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
