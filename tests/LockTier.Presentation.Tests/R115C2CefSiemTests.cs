// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class R115C2CefSiemTests
{
    private const string PemPrivateKey = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----";
    private const string Jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    private const string OpenAiKey = "sk-live-AbCdEfGhIjKlMnOpQrStUvWxYz012345";
    private static readonly string StripeKey = string.Concat("sk_", "live_", "51HrAbCdEfGhIjKlMnOpQrStUvWxYz");
    private static readonly string GitHubToken = string.Concat("ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");

    [Fact]
    public void FormatDetection_RedactsSecretsInHeaderFields()
    {
        var line = CefSiemFormatter.FormatDetection(
            signatureId: $"LT|{PemPrivateKey}",
            name: $"Leak {Jwt} {OpenAiKey} {StripeKey} {GitHubToken} password is prosePass99",
            severity: 8,
            action: "blocked",
            timestampUtc: DateTimeOffset.FromUnixTimeMilliseconds(1766620800000));

        Assert.DoesNotContain("BEGIN PRIVATE KEY", line, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7", line, StringComparison.Ordinal);
        Assert.DoesNotContain(Jwt, line, StringComparison.Ordinal);
        Assert.DoesNotContain("eyJhbGciOiJIUzI1NiJ9", line, StringComparison.Ordinal);
        Assert.DoesNotContain(OpenAiKey, line, StringComparison.Ordinal);
        Assert.DoesNotContain(StripeKey, line, StringComparison.Ordinal);
        Assert.DoesNotContain("sk_live_", line, StringComparison.Ordinal);
        Assert.DoesNotContain(GitHubToken, line, StringComparison.Ordinal);
        Assert.DoesNotContain("sk-live-", line, StringComparison.Ordinal);
        Assert.DoesNotContain("prosePass99", line, StringComparison.Ordinal);
    }

    [Fact]
    public void FormatDetection_RedactsCategoryActionAppNameAndDetailSecrets()
    {
        var line = CefSiemFormatter.FormatDetection(
            signatureId: "LT-1",
            name: "Credential Access",
            severity: 9,
            action: $"blocked-{OpenAiKey}",
            category: $"password=catSecret123 {Jwt}",
            appName: @"C:\Users\alice\AppData\Local\Temp\cursor.exe",
            detail: $"password=hunter2 Authorization: Bearer abcdef1234567890 https://alice:s3cr3tPass@example.com/x " +
                    $"https://onlyuser@example.org/path OPENAI_API_KEY={OpenAiKey} C:/Users/carol/AppData/Roaming/mcp.json /home/bob/.config/mcp.json " +
                    $"alice@example.com 192.168.10.20 api_key=plainApiKeyValue123",
            timestampUtc: DateTimeOffset.FromUnixTimeMilliseconds(1766620800000));

        Assert.DoesNotContain("catSecret123", line, StringComparison.Ordinal);
        Assert.DoesNotContain("hunter2", line, StringComparison.Ordinal);
        Assert.DoesNotContain("abcdef1234567890", line, StringComparison.Ordinal);
        Assert.DoesNotContain("s3cr3tPass", line, StringComparison.Ordinal);
        Assert.DoesNotContain("onlyuser", line, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("plainApiKeyValue123", line, StringComparison.Ordinal);
        Assert.DoesNotContain("alice", line, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("carol", line, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("bob", line, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("alice@example.com", line, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("192.168.10.20", line, StringComparison.Ordinal);
        Assert.DoesNotContain("AppData", line, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(".config", line, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("sk-live-", line, StringComparison.Ordinal);
        Assert.Contains("act=blocked", line, StringComparison.Ordinal);
    }

    [Fact]
    public void FormatDetection_StripsBidiZeroWidthAndUnicodeLineSeparatorsFromEveryField()
    {
        var line = CefSiemFormatter.FormatDetection(
            signatureId: "LT\u2066-1\u202E",
            name: "Evil\u202Egnp.exe\u200B\uFEFF",
            severity: 7,
            action: "blocked\u2028forged",
            category: "cat\u200D\u2029egory\u00AD",
            appName: "app\u2060\u200Ename\u200F",
            detail: "detail\u2028line\u2029para\u2067\u2069\u200C",
            timestampUtc: DateTimeOffset.FromUnixTimeMilliseconds(1766620800000));

        foreach (var forbidden in new[] { '\u202E', '\u2028', '\u2029', '\u200B', '\u200C', '\u200D', '\u200E', '\u200F', '\u2060', '\u2066', '\u2067', '\u2069', '\uFEFF', '\u00AD' })
        {
            Assert.DoesNotContain(forbidden, line);
        }

        Assert.DoesNotContain('\r', line);
        Assert.DoesNotContain('\n', line);
        Assert.StartsWith("CEF:0|OpenDKG|LockTier|1.3|", line, StringComparison.Ordinal);
    }

    [Fact]
    public void FormatDetection_BoundsOversizedFieldsWithoutThrowingOrEmittingNewlines()
    {
        var huge = new string('A', 100_000);

        var line = CefSiemFormatter.FormatDetection(
            signatureId: huge,
            name: huge,
            severity: 5,
            action: huge,
            category: huge,
            appName: huge,
            detail: huge,
            timestampUtc: DateTimeOffset.FromUnixTimeMilliseconds(1766620800000));

        Assert.True(line.Length <= 2048, $"CEF line was not bounded (length {line.Length}).");
        Assert.StartsWith("CEF:0|OpenDKG|LockTier|1.3|", line, StringComparison.Ordinal);
        Assert.DoesNotContain('\r', line);
        Assert.DoesNotContain('\n', line);
    }

    [Fact]
    public void FormatDetection_HandlesNullEmptyNegativeSeverityAndUnicodeSurrogateEdgeCases()
    {
        var defaults = CefSiemFormatter.FormatDetection(null!, null!, -25, null!, timestampUtc: DateTimeOffset.UnixEpoch);
        Assert.StartsWith("CEF:0|OpenDKG|LockTier|1.3|LT-EVENT|LockTier Detection|0|rt=0 act=observed", defaults, StringComparison.Ordinal);

        var clamped = CefSiemFormatter.FormatDetection("", " ", 25, "", "", "", "", DateTimeOffset.UnixEpoch);
        Assert.StartsWith("CEF:0|OpenDKG|LockTier|1.3|LT-EVENT|LockTier Detection|10|rt=0 act=observed", clamped, StringComparison.Ordinal);

        var edge = CefSiemFormatter.FormatDetection(
            signatureId: "LT-\uD800-1",
            name: "Name\uDC00End",
            severity: 5,
            action: "blocked",
            category: "cat\uD83D",
            appName: "app\uDE00",
            detail: "detail\uD83D\uDE00ok",
            timestampUtc: DateTimeOffset.MaxValue);

        Assert.True(IsWellFormedUtf16(edge), "CEF output contains an unpaired UTF-16 surrogate.");
        Assert.Contains("detail\U0001F600ok", edge, StringComparison.Ordinal);
        Assert.StartsWith("CEF:0|OpenDKG|LockTier|1.3|", edge, StringComparison.Ordinal);
        Assert.DoesNotContain('\r', edge);
        Assert.DoesNotContain('\n', edge);

        var minTs = CefSiemFormatter.FormatDetection("LT-1", "Name", 5, "observed", timestampUtc: DateTimeOffset.MinValue);
        Assert.Contains("rt=-62135596800000 ", minTs, StringComparison.Ordinal);
    }

    private static bool IsWellFormedUtf16(string value)
    {
        for (var i = 0; i < value.Length; i++)
        {
            var ch = value[i];
            if (char.IsHighSurrogate(ch))
            {
                if (i + 1 >= value.Length || !char.IsLowSurrogate(value[i + 1]))
                {
                    return false;
                }

                i++;
            }
            else if (char.IsLowSurrogate(ch))
            {
                return false;
            }
        }

        return true;
    }

    [Fact]
    public void FormatDetection_FuzzCorpusNeverCrashesOrViolatesCefInvariants()
    {
        var pieces = new[]
        {
            "a", "Z", "0", "severe", "|", "\\", "=", "\r", "\n", "\t", "\0", "\u0001", "\u007F", "\u0085",
            "\u2028", "\u2029", "\u202E", "\u2066", "\u2069", "\u200B", "\u200C", "\u200D", "\uFEFF", "\u00AD",
            "\uD800", "\uDC00", "\U0001F600", "password=hunter2", "password is prose77",
            "sk-live-ABCDEFGHIJKLMNOPQRST", "sk_live_51AbCdEfGhIjKlMnOpQr", "Bearer token12345",
            "-----BEGIN PRIVATE KEY-----", "MIIEvQIBADANBgkqhkiG9w0BAQEF", "-----END PRIVATE KEY-----",
            "https://user:pass@example.com/a", @"C:\Users\alice\file.txt", "C:/Users/carol/x", "/home/bob/y",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        };
        var rng = new Random(11502);
        string Generate()
        {
            var sb = new StringBuilder();
            var count = rng.Next(0, 14);
            for (var i = 0; i < count; i++)
            {
                sb.Append(pieces[rng.Next(pieces.Length)]);
            }

            if (rng.Next(6) == 0)
            {
                sb.Append(new string('X', 1500));
            }

            return sb.ToString();
        }

        for (var iteration = 0; iteration < 250; iteration++)
        {
            var severity = rng.Next(-50, 60);
            var line = CefSiemFormatter.FormatDetection(
                Generate(),
                Generate(),
                severity,
                Generate(),
                rng.Next(3) == 0 ? null : Generate(),
                rng.Next(3) == 0 ? null : Generate(),
                rng.Next(3) == 0 ? null : Generate(),
                DateTimeOffset.FromUnixTimeMilliseconds(rng.NextInt64(-62_135_596_800_000L, 253_402_300_799_000L)));

            Assert.True(line.Length <= 2048, $"Iteration {iteration}: CEF line length {line.Length} exceeded bound.");
            Assert.StartsWith("CEF:0|OpenDKG|LockTier|1.3|", line, StringComparison.Ordinal);
            Assert.Contains($"|{Math.Clamp(severity, 0, 10)}|rt=", line, StringComparison.Ordinal);
            Assert.True(IsWellFormedUtf16(line), $"Iteration {iteration}: unpaired surrogate emitted.");
            Assert.DoesNotContain('\r', line);
            Assert.DoesNotContain('\n', line);
            foreach (var forbidden in new[] { '\u202E', '\u2028', '\u2029', '\u200B', '\u200D', '\u2066', '\uFEFF', '\u00AD', '\u0085' })
            {
                Assert.DoesNotContain(forbidden, line);
            }
        }
    }

    [Fact]
    public void FormatDetection_RedactsSecretsEmbeddedWithoutWordBoundaries()
    {
        var line = CefSiemFormatter.FormatDetection(
            signatureId: $"Z{OpenAiKey}",
            name: "Xpassword=embeddedPass77 Xpassword is embeddedProse88",
            severity: 6,
            action: "blocked",
            category: $"Z{Jwt}",
            appName: "XC:/Users/carol/AppData/Roaming/mcp.json",
            detail: "Z/home/bob/.config/mcp.json Xhttps://onlyuser@example.org/x ZBearer embeddedTok99 " +
                    "Z-----BEGIN PRIVATE KEY----- MIIEvQIBADANBgkqhkiG9w0BAQEF -----END PRIVATE KEY-----",
            timestampUtc: DateTimeOffset.FromUnixTimeMilliseconds(1766620800000));

        Assert.DoesNotContain(OpenAiKey, line, StringComparison.Ordinal);
        Assert.DoesNotContain("embeddedPass77", line, StringComparison.Ordinal);
        Assert.DoesNotContain("embeddedProse88", line, StringComparison.Ordinal);
        Assert.DoesNotContain("eyJhbGciOiJIUzI1NiJ9", line, StringComparison.Ordinal);
        Assert.DoesNotContain("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV", line, StringComparison.Ordinal);
        Assert.DoesNotContain("carol", line, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("bob", line, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("onlyuser", line, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("embeddedTok99", line, StringComparison.Ordinal);
        Assert.DoesNotContain("BEGIN PRIVATE KEY", line, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("MIIEvQIBADANBgkqhkiG9w0BAQEF", line, StringComparison.Ordinal);
    }

    [Fact]
    public void FormatDetection_PreservesStrictCefHeaderAndExtensionEscaping()
    {
        var line = CefSiemFormatter.FormatDetection(
            signatureId: "LT-A|B\\C",
            name: "Head|er\\Name\r\nInjected=1",
            severity: 9,
            action: "BLOCKED",
            category: "cat=eq\\bs|pipe",
            appName: "tool=eq\\bs",
            detail: "a=b c\\d | e\r\nf\tg",
            timestampUtc: DateTimeOffset.FromUnixTimeMilliseconds(1766620800000));

        // CEF header: backslash escaped first, then pipe; CR/LF become spaces (not new records).
        Assert.StartsWith("CEF:0|OpenDKG|LockTier|1.3|LT-A\\|B\\\\C|Head\\|er\\\\Name  Injected=1|9|rt=1766620800000 act=blocked", line, StringComparison.Ordinal);
        // CEF extension: backslash and equals escaped.
        Assert.Contains("cat=cat\\=eq\\\\bs|pipe", line, StringComparison.Ordinal);
        Assert.Contains("sproc=tool\\=eq\\\\bs", line, StringComparison.Ordinal);
        Assert.Contains("msg=a\\=b c\\\\d | e  f g", line, StringComparison.Ordinal);
        Assert.DoesNotContain('\r', line);
        Assert.DoesNotContain('\n', line);
        Assert.Equal(7, line.Split('|', 8)[..7].Length);
    }
}
