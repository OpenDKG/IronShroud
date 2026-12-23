// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace LockTier.Presentation;

public sealed record DataProtectionFinding(
    string SecretType,
    string Severity,
    string MaskedPreview,
    string Location,
    string Summary);

public sealed record BreachExposureResult(
    bool Checked,
    bool IsExposed,
    int BreachCount,
    string Message);

/// <summary>
/// Local-first Data Protection (DLP &amp; Secret Guard) for LockTier.
/// 1. Detects exposed API keys, private keys, tokens, and sensitive credential exfiltration locally.
///    Never stores or displays raw secrets (strict masked previews only).
/// 2. Scans local project/workspace folders for exposed secrets or unignored .env files before upload/AI sharing.
/// 3. Performs privacy-preserving k-anonymity password breach checks against HIBP (sends ONLY the first 5 SHA-1 hex chars).
/// </summary>
public static class LocalDataProtectionGuard
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);

    private static readonly (string Name, string Severity, Regex Pattern)[] SecretPatterns =
    [
        ("PEM Private Key", "critical", new Regex(@"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----", RegexOptions.Compiled, RegexTimeout)),
        ("PGP Private Key Block", "critical", new Regex(@"-----BEGIN PGP PRIVATE KEY BLOCK-----", RegexOptions.Compiled, RegexTimeout)),
        ("PuTTY Private Key", "critical", new Regex(@"PuTTY-User-Key-File-\d+:", RegexOptions.Compiled, RegexTimeout)),
        ("OpenAI / Anthropic API Key", "critical", new Regex(@"\bsk-(?:proj-|ant-api\d{2}-)?[A-Za-z0-9_-]{24,}\b", RegexOptions.NonBacktracking, RegexTimeout)),
        ("Stripe Live Secret Key", "critical", new Regex(@"(?<![A-Za-z0-9])(?:sk|rk)_live_[A-Za-z0-9]{20,}(?![A-Za-z0-9])", RegexOptions.Compiled, RegexTimeout)),
        ("Stripe Webhook Secret", "critical", new Regex(@"\bwhsec_[A-Za-z0-9]{32,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("GitHub Personal Access Token", "critical", new Regex(@"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b", RegexOptions.Compiled, RegexTimeout)),
        ("npm Access Token", "critical", new Regex(@"\bnpm_[A-Za-z0-9]{36}\b", RegexOptions.Compiled, RegexTimeout)),
        ("PyPI API Token", "critical", new Regex(@"\bpypi-[A-Za-z0-9_-]{40,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("GitLab Personal Access Token", "critical", new Regex(@"\bglpat-[A-Za-z0-9_-]{20,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("Hugging Face Token", "critical", new Regex(@"\bhf_[A-Za-z0-9]{20,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("Azure Storage Account Key", "critical", new Regex(@"(?i)\bAccountKey\s*=\s*[A-Za-z0-9+/]{40,}={0,2}", RegexOptions.Compiled, RegexTimeout)),
        ("AWS Access Key ID", "high", new Regex(@"\bAKIA[0-9A-Z]{16}\b", RegexOptions.Compiled, RegexTimeout)),
        ("AWS Secret Access Key", "critical", new Regex(@"(?i)\baws_secret_access_key\s*[:=]\s*['""]?[A-Za-z0-9/+=]{40}['""]?", RegexOptions.Compiled, RegexTimeout)),
        ("Slack Token", "high", new Regex(@"\bxox[baprs]-[0-9A-Za-z-]{12,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("Google API Key", "high", new Regex(@"\bAIza[0-9A-Za-z_-]{35}\b", RegexOptions.Compiled, RegexTimeout)),
        ("OpenDKG Access Token", "high", new Regex(@"\bopd_[A-Za-z0-9_-]{16,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("Telegram Bot Token", "high", new Regex(@"\b\d{8,11}:AA[A-Za-z0-9_-]{33}\b", RegexOptions.NonBacktracking, RegexTimeout)),
        ("JWT Token", "high", new Regex(@"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", RegexOptions.Compiled, RegexTimeout)),
        ("Database Connection String", "critical", new Regex(@"(?i)\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^:\s/'""]+:[^@\s'""]{4,}@[^\s'""]+", RegexOptions.Compiled, RegexTimeout)),
        ("Authorization Bearer Token", "high", new Regex(@"(?i)\bAuthorization\s*:\s*Bearer\s+[A-Za-z0-9._-]{20,}", RegexOptions.Compiled, RegexTimeout)),
        ("Hardcoded Password / Secret", "high", new Regex(@"(?i)\b(?:DB_PASSWORD|DATABASE_PASSWORD|API_SECRET|CLIENT_SECRET|JWT_SECRET|APP_SECRET)\s*[:=]\s*['""]?[^\s'""#]{8,}['""]?", RegexOptions.NonBacktracking, RegexTimeout)),
    ];

    private static readonly string[] ExfilCommandNeedles =
    [
        "curl ", "wget ", "invoke-webrequest", "invoke-restmethod", "nc ", "ncat ",
    ];

    private static readonly string[] ExfilUploadIndicators =
    [
        " -d ", " --data", " -f ", " --form", " -t ", " --upload-file",
        "-body", "-infile", " -method post", " -x post", " -x put",
        "post-file", "upload", "| nc ", "| ncat ", "| curl ",
    ];

    private static readonly string[] SensitiveTargetNeedles =
    [
        "id_rsa", "id_ed25519", ".aws/credentials", @".aws\credentials",
        "login data", "exodus.wallet", "metamask", ".env",
    ];

    private static readonly HashSet<string> SkippedDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", "node_modules", "bin", "obj", "target", "dist", "build", ".venv", "venv", ".vs", ".idea", "packages",
    };

    private static readonly HashSet<string> SkippedBinaryExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".pdb", ".so", ".dylib", ".a", ".lib", ".o", ".obj", ".wasm", ".bin", ".dat",
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svg", ".tiff",
        ".pdf", ".zip", ".gz", ".tar", ".tgz", ".7z", ".rar", ".xz", ".bz2", ".nupkg", ".snupkg", ".jar", ".class", ".pyc",
        ".woff", ".woff2", ".ttf", ".otf", ".eot",
        ".mp3", ".mp4", ".wav", ".avi", ".mov", ".mkv", ".webm", ".flac",
        ".db", ".sqlite", ".sqlite3", ".db-wal", ".db-shm", ".quar",
    };

    private static bool IsLikelyBinary(byte[] bytes)
    {
        var probe = Math.Min(bytes.Length, 512);
        for (var i = 0; i < probe; i++)
        {
            if (bytes[i] == 0)
            {
                return true;
            }
        }

        return false;
    }

    public static string MaskSecret(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Length <= 8)
        {
            return "[REDACTED]";
        }

        if (raw.StartsWith("-----BEGIN", StringComparison.Ordinal))
        {
            return "-----BEGIN … PRIVATE KEY-----";
        }

        return $"{raw[..4]}…{raw[^2..]}";
    }

    public static string StripInvisibleCharacters(string content)
    {
        if (string.IsNullOrEmpty(content))
        {
            return content;
        }

        StringBuilder? sb = null;
        for (var i = 0; i < content.Length; i++)
        {
            var ch = content[i];
            var invisible = ch is '\u200B' or '\u200C' or '\u200D' or '\u200E' or '\u200F'
                or '\u2060' or '\uFEFF' or '\u00AD';
            if (invisible)
            {
                sb ??= new StringBuilder(content.Length).Append(content, 0, i);
            }
            else
            {
                sb?.Append(ch);
            }
        }

        return sb is null ? content : sb.ToString();
    }

    public static IReadOnlyList<DataProtectionFinding> ScanText(string? content, string sourceLabel)
    {
        var findings = new List<DataProtectionFinding>();
        if (string.IsNullOrWhiteSpace(content))
        {
            return findings;
        }

        var cleaned = StripInvisibleCharacters(content);
        var surfaces = ReferenceEquals(cleaned, content)
            ? new[] { content }
            : new[] { content, cleaned };
        var seenTypes = new HashSet<string>(StringComparer.Ordinal);

        foreach (var surface in surfaces)
        {
            foreach (var (name, severity, regex) in SecretPatterns)
            {
                if (seenTypes.Contains(name))
                {
                    continue;
                }

                foreach (Match match in regex.Matches(surface))
                {
                    if (!match.Success) continue;
                    if (IsKnownPlaceholderOrDocExample(name, match.Value, surface, match.Index))
                    {
                        continue;
                    }

                    var masked = MaskSecret(match.Value);
                    findings.Add(new DataProtectionFinding(
                        name,
                        severity,
                        masked,
                        sourceLabel,
                        $"Exposed {name} ({masked}) detected in {sourceLabel}."));
                    seenTypes.Add(name);
                    break;
                }
            }
        }

        return findings;
    }

    /// <summary>
    /// Filters unambiguous documentation samples and placeholder values (K114/K117) so real
    /// developer READMEs, Docker Compose localhost files, and tutorial snippets do not trigger
    /// false-positive Critical alerts while keeping real secret detection intact.
    /// </summary>
    internal static bool IsKnownPlaceholderOrDocExample(string secretType, string rawMatch, string fullContent, int matchIndex)
    {
        if (string.IsNullOrWhiteSpace(rawMatch)) return true;

        var lower = rawMatch.ToLowerInvariant();

        // 1. Official public documentation examples (AWS docs, jwt.io sample)
        if (rawMatch.Equals("AKIAIOSFODNN7EXAMPLE", StringComparison.Ordinal) ||
            rawMatch.Contains("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", StringComparison.Ordinal) ||
            rawMatch.StartsWith("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkw", StringComparison.Ordinal))
        {
            return true;
        }

        // 2. Explicit placeholder words, test fixtures and repeated/dummy runs
        if (lower.Contains("xxxxxxxx", StringComparison.Ordinal) ||
            lower.Contains("00000000", StringComparison.Ordinal) ||
            lower.Contains("qwerty", StringComparison.Ordinal) ||
            lower.Contains("placeholder", StringComparison.Ordinal) ||
            lower.Contains("exampleplaceholder", StringComparison.Ordinal) ||
            lower.Contains("your_access_token", StringComparison.Ordinal) ||
            lower.Contains("your-bot-token", StringComparison.Ordinal) ||
            lower.Contains("your_api_key", StringComparison.Ordinal) ||
            lower.Contains("your-api-key", StringComparison.Ordinal) ||
            lower.Contains("with_your", StringComparison.Ordinal) ||
            lower.Contains("your_", StringComparison.Ordinal) ||
            lower.Contains("your-", StringComparison.Ordinal) ||
            lower.Contains("replace", StringComparison.Ordinal) ||
            lower.Contains("changeme", StringComparison.Ordinal) ||
            lower.Contains("change-me", StringComparison.Ordinal) ||
            lower.Contains("change_me", StringComparison.Ordinal) ||
            lower.Contains("changeit", StringComparison.Ordinal) ||
            lower.Contains("dummy", StringComparison.Ordinal) ||
            lower.Contains("fake", StringComparison.Ordinal) ||
            lower.Contains("mock", StringComparison.Ordinal) ||
            lower.Contains("sample", StringComparison.Ordinal) ||
            lower.Contains("not-real", StringComparison.Ordinal) ||
            lower.Contains("notreal", StringComparison.Ordinal) ||
            lower.Contains("redacted", StringComparison.Ordinal) ||
            lower.Contains("fixture", StringComparison.Ordinal) ||
            lower.Contains("test-", StringComparison.Ordinal) ||
            lower.Contains("-test", StringComparison.Ordinal) ||
            lower.Contains("test_", StringComparison.Ordinal) ||
            lower.Contains("_test", StringComparison.Ordinal))
        {
            return true;
        }

        // 3. Local-dev database connection strings (localhost / 127.0.0.1 / example.com)
        if (string.Equals(secretType, "Database Connection String", StringComparison.Ordinal) &&
            (lower.Contains("@localhost", StringComparison.Ordinal) ||
             lower.Contains("@127.0.0.1", StringComparison.Ordinal) ||
             lower.Contains("@example.com", StringComparison.Ordinal)))
        {
            return true;
        }

        // 4. PEM / PGP header mentioned inline in prose/docs (e.g. "files start with -----BEGIN PRIVATE KEY----- and end")
        //    A real key block always has the header alone on its own line. JSON API bodies encode that
        //    line break as a literal \n, so also require that no base64 key material follows a real or
        //    escaped line break; otherwise compact-JSON / prefixed PEM blocks are wrongly exempted.
        if (secretType is "PEM Private Key" or "PGP Private Key Block")
        {
            var lineStart = matchIndex == 0 ? 0 : fullContent.LastIndexOf('\n', matchIndex - 1) + 1;
            var before = fullContent.AsSpan(lineStart, matchIndex - lineStart).Trim();
            var afterStart = matchIndex + rawMatch.Length;
            if (StartsWithPemKeyMaterialAfterBreak(fullContent.AsSpan(afterStart)))
            {
                return false;
            }

            var lineEnd = fullContent.IndexOf('\n', afterStart);
            if (lineEnd < 0) lineEnd = fullContent.Length;
            var after = fullContent.AsSpan(afterStart, lineEnd - afterStart).Trim();
            var hasFollowingLine = lineEnd < fullContent.Length;

            if (before.Length > 0 || after.Length > 0 || !hasFollowingLine)
            {
                return true;
            }
        }

        return false;
    }

    private static bool StartsWithPemKeyMaterialAfterBreak(ReadOnlySpan<char> tail)
    {
        if (tail.Length > 2048)
        {
            tail = tail[..2048];
        }

        var pos = 0;
        while (pos < tail.Length && (tail[pos] == ' ' || tail[pos] == '\t'))
        {
            pos++;
        }

        var hadBreak = false;
        while (pos < tail.Length)
        {
            if (tail[pos] is '\r' or '\n')
            {
                pos++;
                hadBreak = true;
                continue;
            }

            if (tail[pos] == '\\' && pos + 1 < tail.Length && tail[pos + 1] is 'n' or 'r')
            {
                pos += 2;
                hadBreak = true;
                continue;
            }

            break;
        }

        if (!hadBreak)
        {
            return false;
        }

        // Inspect up to the first few logical lines after the header (real or JSON-escaped newlines).
        for (var line = 0; line < 10 && pos < tail.Length; line++)
        {
            var start = pos;
            while (pos < tail.Length)
            {
                if (tail[pos] is '\r' or '\n')
                {
                    break;
                }

                if (tail[pos] == '\\' && pos + 1 < tail.Length && tail[pos + 1] is 'n' or 'r')
                {
                    break;
                }

                pos++;
            }

            var seg = tail[start..pos].Trim();
            while (pos < tail.Length)
            {
                if (tail[pos] is '\r' or '\n')
                {
                    pos++;
                    continue;
                }

                if (tail[pos] == '\\' && pos + 1 < tail.Length && tail[pos + 1] is 'n' or 'r')
                {
                    pos += 2;
                    continue;
                }

                break;
            }

            if (seg.Length == 0)
            {
                continue;
            }

            if (seg.StartsWith("-----END", StringComparison.Ordinal))
            {
                return false;
            }

            // PGP armor header lines (e.g. "Version: GnuPG v2") precede the blank line + base64 body.
            if (seg.Contains(':'))
            {
                continue;
            }

            if (seg.Length >= 16)
            {
                var b64 = 0;
                foreach (var ch in seg)
                {
                    if (char.IsAsciiLetterOrDigit(ch) || ch is '+' or '/' or '=')
                    {
                        b64++;
                    }
                }

                if (b64 * 10 >= seg.Length * 9)
                {
                    return true;
                }
            }

            if (line >= 2)
            {
                break;
            }
        }

        return false;
    }

    public static LocalHeuristicMatch? EvaluateCommandLineForDataLeak(string? commandLine, string processName)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return null;
        var lower = commandLine.ToLowerInvariant();

        // Ignore legitimate SSH/SCP key authentication (-i ~/.ssh/id_ed25519)
        if ((lower.Contains("scp ", StringComparison.Ordinal) || lower.Contains("ssh ", StringComparison.Ordinal)) &&
            lower.Contains(" -i ", StringComparison.Ordinal))
        {
            return null;
        }

        var hasExfilTool = ExfilCommandNeedles.Any(n => lower.Contains(n, StringComparison.Ordinal));
        if (!hasExfilTool) return null;

        // Require an explicit upload/POST/pipe indicator so harmless scripts mentioning key names never false-positive
        var hasUploadIntent = ExfilUploadIndicators.Any(u => lower.Contains(u, StringComparison.Ordinal));
        if (!hasUploadIntent) return null;

        var matchedTarget = SensitiveTargetNeedles.FirstOrDefault(t => lower.Contains(t, StringComparison.Ordinal));
        if (matchedTarget is null) return null;

        return new LocalHeuristicMatch(
            Indicator: $"dlp:exfil:{processName.ToLowerInvariant()}",
            PolicyCategory: "security:spyware",
            Reason: $"Data Protection (DLP) flagged {processName} attempting to upload sensitive file/store ('{matchedTarget}') over network.",
            Confidence: 0.85);
    }

    private const long MaxFullReadBytes = 2L * 1024 * 1024;   // Read full text up to 2 MiB
    private const long MaxWindowedFileBytes = 20L * 1024 * 1024; // Scan head+tail windows up to 20 MiB
    private const int WindowChunkBytes = 512 * 1024;

    public static int LastSkippedLargeFiles { get; private set; }

    private static string? TryReadScannableText(string filePath, long fileLength)
    {
        if (fileLength <= 0)
        {
            // Zero-length regular files carry no secrets; FIFOs/special files report length 0
            // and opening one for read blocks indefinitely (DoS on explicit scan-secrets paths).
            return null;
        }

        if (fileLength <= MaxFullReadBytes)
        {
            var raw = File.ReadAllBytes(filePath);
            if (IsLikelyBinary(raw)) return null;
            return DecodeUtfText(raw);
        }

        // For large text/log files (2 MiB .. 20 MiB), scan both head 512 KiB and tail 512 KiB
        // so secrets at either end of a large log/dump are never silently missed.
        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        var head = new byte[Math.Min(WindowChunkBytes, (int)fileLength)];
        var headRead = fs.Read(head, 0, head.Length);
        if (headRead <= 0) return null;
        if (headRead < head.Length) Array.Resize(ref head, headRead);
        if (IsLikelyBinary(head)) return null;

        var tail = new byte[WindowChunkBytes];
        fs.Seek(-WindowChunkBytes, SeekOrigin.End);
        var tailRead = fs.Read(tail, 0, tail.Length);
        if (tailRead < tail.Length) Array.Resize(ref tail, Math.Max(0, tailRead));
        return DecodeUtfText(head) + "\n" + (tailRead > 0 ? DecodeUtfText(tail) : string.Empty);
    }

    private static string DecodeUtfText(byte[] raw)
    {
        if (raw.Length >= 2 && raw[0] == 0xFF && raw[1] == 0xFE)
        {
            return Encoding.Unicode.GetString(raw, 2, raw.Length - 2);
        }
        if (raw.Length >= 2 && raw[0] == 0xFE && raw[1] == 0xFF)
        {
            return Encoding.BigEndianUnicode.GetString(raw, 2, raw.Length - 2);
        }
        if (raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF)
        {
            return Encoding.UTF8.GetString(raw, 3, raw.Length - 3);
        }
        return Encoding.UTF8.GetString(raw);
    }

    public static IReadOnlyList<DataProtectionFinding> ScanDirectoryForSecrets(string rootPath, int maxFiles = 1500)
    {
        LastSkippedLargeFiles = 0;
        var findings = new List<DataProtectionFinding>();
        if (string.IsNullOrWhiteSpace(rootPath))
        {
            return findings;
        }

        // Support scanning a single file directly (e.g. `locktier scan-secrets .env`)
        if (File.Exists(rootPath))
        {
            try
            {
                var info = new FileInfo(rootPath);
                if ((File.GetAttributes(rootPath) & FileAttributes.ReparsePoint) != 0 || info.LinkTarget is not null)
                {
                    return findings;
                }

                if (info.Length > MaxWindowedFileBytes)
                {
                    LastSkippedLargeFiles = 1;
                    return findings;
                }

                var text = TryReadScannableText(rootPath, info.Length);
                if (!string.IsNullOrEmpty(text))
                {
                    findings.AddRange(ScanText(text, Path.GetFileName(rootPath)));
                }
            }
            catch
            {
                // Ignore unreadable single file.
            }

            return findings;
        }

        if (!Directory.Exists(rootPath))
        {
            return findings;
        }

        var scanned = 0;
        var stack = new Stack<string>();
        stack.Push(rootPath);

        while (stack.Count > 0 && scanned < maxFiles && findings.Count < 100)
        {
            var dir = stack.Pop();
            IEnumerable<string> subDirs;
            try
            {
                subDirs = Directory.EnumerateDirectories(dir);
            }
            catch
            {
                continue;
            }

            foreach (var sub in subDirs)
            {
                var name = Path.GetFileName(sub);
                if (string.IsNullOrWhiteSpace(name) || SkippedDirectories.Contains(name))
                {
                    continue;
                }

                // K72: Never follow directory symlinks or NTFS junctions to prevent infinite loops and duplicate reports.
                try
                {
                    if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }
                }
                catch
                {
                    continue;
                }

                stack.Push(sub);
            }

            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(dir);
            }
            catch
            {
                continue;
            }

            foreach (var file in files)
            {
                if (scanned >= maxFiles || findings.Count >= 100) break;

                var fileName = Path.GetFileName(file);
                var ext = Path.GetExtension(file);
                if (fileName.StartsWith(".env", StringComparison.OrdinalIgnoreCase) &&
                    (fileName.EndsWith(".example", StringComparison.OrdinalIgnoreCase) ||
                     fileName.EndsWith(".sample", StringComparison.OrdinalIgnoreCase) ||
                     fileName.EndsWith(".template", StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }

                if (!string.IsNullOrEmpty(ext) && SkippedBinaryExtensions.Contains(ext))
                {
                    continue;
                }

                try
                {
                    if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }

                    var info = new FileInfo(file);
                    if (!info.Exists || info.Length == 0)
                    {
                        continue;
                    }

                    if (info.Length > MaxWindowedFileBytes)
                    {
                        LastSkippedLargeFiles++;
                        continue;
                    }

                    var text = TryReadScannableText(file, info.Length);
                    if (string.IsNullOrEmpty(text))
                    {
                        continue;
                    }

                    scanned++;
                    var rel = Path.GetRelativePath(rootPath, file);
                    var hits = ScanText(text, rel);
                    findings.AddRange(hits);
                }
                catch
                {
                    // Skip unreadable files cleanly.
                }
            }
        }

        return findings;
    }

    /// <summary>
    /// Privacy-preserving Have I Been Pwned k-anonymity check.
    /// Computes SHA-1 locally and sends ONLY the 5-character hex prefix (+ Add-Padding: true).
    /// The password/secret never leaves the device and is never logged.
    /// </summary>
    public static async Task<BreachExposureResult> CheckPasswordExposureAsync(
        HttpClient http,
        string secretOrPassword,
        CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(secretOrPassword))
        {
            return new BreachExposureResult(false, false, 0, "Enter a password or token to check anonymously.");
        }

        if (LockTierGuardModeStore.IsStrictOfflineActive())
        {
            return new BreachExposureResult(
                false,
                false,
                0,
                "Strict Offline Mode is active — the breach check requires an outbound request and was not sent.");
        }

#pragma warning disable CA5350 // HIBP k-anonymity range API protocol mandates 5-char SHA-1 prefix
        var hashHex = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(secretOrPassword)));
#pragma warning restore CA5350
        var prefix = hashHex[..5];
        var suffix = hashHex[5..];

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, $"https://api.pwnedpasswords.com/range/{prefix}");
            req.Headers.TryAddWithoutValidation("Add-Padding", "true");
            using var resp = await http.SendAsync(req, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return new BreachExposureResult(false, false, 0, $"Breach check service unavailable (HTTP {(int)resp.StatusCode}).");
            }

            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            foreach (var rawLine in body.Split('\n'))
            {
                var line = rawLine.Trim();
                var sep = line.IndexOf(':');
                if (sep <= 0) continue;
                var candidateSuffix = line[..sep].Trim();
                if (string.Equals(candidateSuffix, suffix, StringComparison.OrdinalIgnoreCase) &&
                    int.TryParse(line[(sep + 1)..].Trim(), out var count) &&
                    count > 0)
                {
                    return new BreachExposureResult(
                        true,
                        true,
                        count,
                        $"EXPOSED in {count:N0} known public data breach(es). Rotate this password/key immediately!");
                }
            }

            return new BreachExposureResult(
                true,
                false,
                0,
                "Clean — not found in any known public breach corpus (checked anonymously via 5-char k-anonymity prefix).");
        }
        catch
        {
            return new BreachExposureResult(false, false, 0, "Unable to reach HIBP k-anonymity API (offline or blocked).");
        }
    }
}
