// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Text;

namespace LockTier.Presentation;

/// <summary>
/// Secret-free Common Event Format (CEF:0) serializer for enterprise SIEM ingestion
/// (Splunk, IBM QRadar, Microsoft Sentinel, Syslog). Escapes header pipes/backslashes,
/// extension equals/backslashes, strips control/BiDi/zero-width/line-separator characters,
/// bounds every field, and redacts secrets, credentials and user paths from ALL fields
/// (header and extension) to prevent log injection and credential disclosure.
/// </summary>
public static class CefSiemFormatter
{
    public const string DeviceVendor = "OpenDKG";
    public const string DeviceProduct = "LockTier";
    public const string DeviceVersion = "1.3";

    private const int MaxSignatureRunes = 128;
    private const int MaxTitleRunes = 256;
    private const int MaxActionRunes = 48;
    private const int MaxCategoryRunes = 96;
    private const int MaxAppNameRunes = 96;
    private const int MaxDetailRunes = 256;

    public static string FormatDetection(
        string signatureId,
        string name,
        int severity,
        string action,
        string? category = null,
        string? appName = null,
        string? detail = null,
        DateTimeOffset? timestampUtc = null)
    {
        var clampedSeverity = Math.Clamp(severity, 0, 10);
        var normalizedAction = string.IsNullOrWhiteSpace(action) ? "observed" : action.Trim().ToLowerInvariant();
        var sig = EscapeHeader(PrepareField(signatureId, "LT-EVENT", MaxSignatureRunes));
        var title = EscapeHeader(PrepareField(name, "LockTier Detection", MaxTitleRunes));
        var act = EscapeExtension(PrepareField(normalizedAction, "observed", MaxActionRunes));
        var ts = (timestampUtc ?? DateTimeOffset.UtcNow).ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture);

        var sb = new StringBuilder(256);
        sb.Append("CEF:0|")
          .Append(DeviceVendor).Append('|')
          .Append(DeviceProduct).Append('|')
          .Append(DeviceVersion).Append('|')
          .Append(sig).Append('|')
          .Append(title).Append('|')
          .Append(clampedSeverity.ToString(CultureInfo.InvariantCulture)).Append('|')
          .Append("rt=").Append(ts)
          .Append(" act=").Append(act);

        if (!string.IsNullOrWhiteSpace(category))
        {
            sb.Append(" cat=").Append(EscapeExtension(PrepareField(category, string.Empty, MaxCategoryRunes)));
        }

        if (!string.IsNullOrWhiteSpace(appName))
        {
            sb.Append(" sproc=").Append(EscapeExtension(PrepareField(appName, string.Empty, MaxAppNameRunes)));
        }

        if (!string.IsNullOrWhiteSpace(detail))
        {
            sb.Append(" msg=").Append(EscapeExtension(PrepareField(detail, string.Empty, MaxDetailRunes)));
        }

        return sb.ToString();
    }

    /// <summary>
    /// Redacts secrets/paths first, then strips CEF-hostile characters and bounds the result so no
    /// header or extension field can inject records, BiDi spoofing or unbounded data.
    /// </summary>
    private static string PrepareField(string? value, string fallback, int maxRunes)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return fallback;
        }

        var redacted = SensitiveTextRedactor.Redact(value.Trim(), maxRunes);
        var clean = SanitizeCefText(redacted);
        return clean.Length == 0 ? fallback : clean;
    }

    private static string SanitizeCefText(string value)
    {
        // Rune-safe: unpaired surrogates are replaced with U+FFFD by EnumerateRunes.
        var sb = new StringBuilder(value.Length);
        foreach (var rune in value.EnumerateRunes())
        {
            if (rune.Value is '\r' or '\n' or '\t')
            {
                sb.Append(' ');
                continue;
            }

            var category = Rune.GetUnicodeCategory(rune);
            if (category is System.Globalization.UnicodeCategory.Control
                or System.Globalization.UnicodeCategory.Format
                or System.Globalization.UnicodeCategory.LineSeparator
                or System.Globalization.UnicodeCategory.ParagraphSeparator
                or System.Globalization.UnicodeCategory.Surrogate)
            {
                continue;
            }

            sb.Append(rune.ToString());
        }

        return sb.ToString().Trim();
    }

    private static string EscapeHeader(string value) =>
        value.Replace("\\", "\\\\", StringComparison.Ordinal)
             .Replace("|", "\\|", StringComparison.Ordinal);

    private static string EscapeExtension(string value) =>
        value.Replace("\\", "\\\\", StringComparison.Ordinal)
             .Replace("=", "\\=", StringComparison.Ordinal);
}
