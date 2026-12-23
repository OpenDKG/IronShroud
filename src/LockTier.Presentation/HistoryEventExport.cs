// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using System.Text.Json;
using LockTier.Contracts.History;

namespace LockTier.Presentation;

/// <summary>
/// Read-only JSON and CSV export of the network event history (FND-005). It carries the same fields
/// in both formats so an operator can archive or diff events without a database; it never reads
/// packet payloads and adds no machine identifiers.
/// </summary>
public static class HistoryEventExport
{
    public const string Schema = "locktier.network-events.v1";

    public const string CsvHeader =
        "type,app,path,pid,protocol,local,remote,direction,state,quality,first_seen_utc,last_seen_utc";

    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
    };

    public static string ToJson(IReadOnlyList<HistoryRow> rows, DateTimeOffset exportedAtUtc)
    {
        ArgumentNullException.ThrowIfNull(rows);

        var payload = new
        {
            schema = Schema,
            exportedAtUtc = exportedAtUtc.ToUniversalTime().ToString("O"),
            count = rows.Count,
            events = rows.Select(row => new
            {
                type = "network",
                app = row.AppDisplayName,
                path = row.AppPath,
                pid = row.ProcessId,
                protocol = row.Protocol,
                local = row.LocalEndpoint,
                remote = row.RemoteEndpoint,
                direction = row.Direction,
                state = row.State,
                quality = row.Quality,
                firstSeenUtc = row.FirstSeenUtc.ToUniversalTime().ToString("O"),
                lastSeenUtc = row.LastSeenUtc.ToUniversalTime().ToString("O"),
            }).ToArray(),
        };

        return JsonSerializer.Serialize(payload, Options);
    }

    /// <summary>
    /// RFC 4180 CSV export of the same rows as <see cref="ToJson"/>. Text fields are neutralized
    /// against spreadsheet formula injection so attacker-controlled process names, descriptions or
    /// paths opened in a spreadsheet cannot execute as a formula.
    /// </summary>
    public static string ToCsv(IReadOnlyList<HistoryRow> rows)
    {
        ArgumentNullException.ThrowIfNull(rows);

        var builder = new StringBuilder();
        builder.AppendLine(CsvHeader);
        foreach (var row in rows)
        {
            builder.AppendLine(string.Join(
                ',',
                "network",
                EscapeCsvField(row.AppDisplayName),
                EscapeCsvField(row.AppPath),
                row.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture),
                EscapeCsvField(row.Protocol),
                EscapeCsvField(row.LocalEndpoint),
                EscapeCsvField(row.RemoteEndpoint),
                EscapeCsvField(row.Direction),
                EscapeCsvField(row.State),
                EscapeCsvField(row.Quality),
                EscapeCsvField(row.FirstSeenUtc.UtcDateTime.ToString("O", System.Globalization.CultureInfo.InvariantCulture)),
                EscapeCsvField(row.LastSeenUtc.UtcDateTime.ToString("O", System.Globalization.CultureInfo.InvariantCulture))));
        }

        return builder.ToString();
    }

    /// <summary>Escapes one CSV text field and neutralizes leading spreadsheet formula triggers.</summary>
    public static string EscapeCsvField(string? value)
    {
        var text = value ?? string.Empty;
        var index = 0;
        while (index < text.Length && IsSpreadsheetFormulaPadding(text[index]))
        {
            index++;
        }

        var firstSignificant = index < text.Length ? text[index] : '\0';
        if (text.Length > 0 &&
            (text[0] is '\t' or '\r' or '\n' or '=' or '+' or '-' or '@' ||
             firstSignificant is '=' or '+' or '-' or '@'))
        {
            text = "'" + text;
        }

        return text.Contains('"', StringComparison.Ordinal) ||
               text.Contains(',', StringComparison.Ordinal) ||
               text.Contains('\n', StringComparison.Ordinal) ||
               text.Contains('\r', StringComparison.Ordinal)
            ? $"\"{text.Replace("\"", "\"\"", StringComparison.Ordinal)}\""
            : text;
    }

    private static bool IsSpreadsheetFormulaPadding(char ch)
    {
        if (ch is '\uFEFF' or '\u00AD' or '\u200B' or '\u200C' or '\u200D' or '\u2060')
        {
            return true;
        }

        var category = System.Globalization.CharUnicodeInfo.GetUnicodeCategory(ch);
        return char.IsWhiteSpace(ch) ||
               category is System.Globalization.UnicodeCategory.Control
                   or System.Globalization.UnicodeCategory.Format
                   or System.Globalization.UnicodeCategory.SpaceSeparator;
    }
}
