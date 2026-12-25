// SPDX-License-Identifier: GPL-3.0-or-later
using System.Globalization;
using System.Text;

namespace LockTier.Presentation;

/// <summary>
/// Secret-free Common Event Format (CEF:0) serializer for enterprise SIEM ingestion
/// (Splunk, IBM QRadar, Microsoft Sentinel, Syslog). Escapes header pipes/backslashes,
/// extension equals/newlines, and redacts secrets/user paths to prevent log injection.
/// </summary>
public static class CefSiemFormatter
{
    public const string DeviceVendor = "OpenDKG";
    public const string DeviceProduct = "LockTier";
    public const string DeviceVersion = "1.3";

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
        var sig = EscapeHeader(string.IsNullOrWhiteSpace(signatureId) ? "LT-EVENT" : signatureId.Trim());
        var title = EscapeHeader(string.IsNullOrWhiteSpace(name) ? "LockTier Detection" : name.Trim());
        var act = EscapeExtension(string.IsNullOrWhiteSpace(action) ? "observed" : action.Trim().ToLowerInvariant());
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
            sb.Append(" cat=").Append(EscapeExtension(category.Trim()));
        }

        if (!string.IsNullOrWhiteSpace(appName))
        {
            sb.Append(" sproc=").Append(EscapeExtension(NeuralBehaviorFeatureExtractor.RedactText(appName.Trim(), 96)));
        }

        if (!string.IsNullOrWhiteSpace(detail))
        {
            sb.Append(" msg=").Append(EscapeExtension(NeuralBehaviorFeatureExtractor.RedactText(detail.Trim(), 256)));
        }

        return sb.ToString();
    }

    private static string EscapeHeader(string value)
    {
        var clean = StripControls(value);
        return clean.Replace("\\", "\\\\", StringComparison.Ordinal)
                    .Replace("|", "\\|", StringComparison.Ordinal);
    }

    private static string EscapeExtension(string value)
    {
        var clean = StripControls(value);
        return clean.Replace("\\", "\\\\", StringComparison.Ordinal)
                    .Replace("=", "\\=", StringComparison.Ordinal);
    }

    private static string StripControls(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var ch in value)
        {
            if (ch is '\r' or '\n' or '\t')
            {
                sb.Append(' ');
            }
            else if (!char.IsControl(ch))
            {
                sb.Append(ch);
            }
        }

        return sb.ToString().Trim();
    }
}
