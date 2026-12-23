// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Text.Json;
using LockTier.Contracts.History;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class HistoryEventExportTests
{
    [Fact]
    public void Export_carries_the_same_fields_as_the_csv_export()
    {
        var row = new HistoryRow
        {
            AppDisplayName = "browser.exe",
            AppPath = @"C:\Apps\browser.exe",
            ProcessId = 4242,
            Protocol = "TCP",
            LocalEndpoint = "127.0.0.1:50000",
            RemoteEndpoint = "1.1.1.1:443",
            Direction = "Outbound",
            State = "Established",
            Quality = "Live",
            FirstSeenUtc = new DateTimeOffset(2026, 11, 17, 9, 0, 0, TimeSpan.Zero),
            LastSeenUtc = new DateTimeOffset(2026, 11, 17, 9, 5, 0, TimeSpan.Zero),
        };

        var json = HistoryEventExport.ToJson([row], new DateTimeOffset(2026, 11, 17, 9, 30, 0, TimeSpan.Zero));

        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        Assert.Equal(HistoryEventExport.Schema, root.GetProperty("schema").GetString());
        Assert.Equal(1, root.GetProperty("count").GetInt32());

        var exported = Assert.Single(root.GetProperty("events").EnumerateArray());
        Assert.Equal("network", exported.GetProperty("type").GetString());
        Assert.Equal("browser.exe", exported.GetProperty("app").GetString());
        Assert.Equal(@"C:\Apps\browser.exe", exported.GetProperty("path").GetString());
        Assert.Equal(4242, exported.GetProperty("pid").GetInt32());
        Assert.Equal("TCP", exported.GetProperty("protocol").GetString());
        Assert.Equal("127.0.0.1:50000", exported.GetProperty("local").GetString());
        Assert.Equal("1.1.1.1:443", exported.GetProperty("remote").GetString());
        Assert.Equal("Outbound", exported.GetProperty("direction").GetString());
        Assert.Equal("Established", exported.GetProperty("state").GetString());
        Assert.Equal("Live", exported.GetProperty("quality").GetString());
        Assert.Equal("2026-11-17T09:00:00.0000000+00:00", exported.GetProperty("firstSeenUtc").GetString());
    }

    [Fact]
    public void Csv_export_neutralizes_spreadsheet_formulas_and_preserves_csv_escaping()
    {
        var row = new HistoryRow
        {
            AppDisplayName = "=cmd|'/C calc'!A0",
            AppPath = "  +SUM(1,2)",
            ProcessId = 42,
            Protocol = "TCP",
            LocalEndpoint = "127.0.0.1:50000",
            RemoteEndpoint = "1.1.1.1:443",
            Direction = "Outbound",
            State = "Established",
            Quality = "Live",
            FirstSeenUtc = new DateTimeOffset(2026, 11, 17, 9, 0, 0, TimeSpan.Zero),
            LastSeenUtc = new DateTimeOffset(2026, 11, 17, 9, 5, 0, TimeSpan.Zero),
        };
        var quoted = row with
        {
            AppDisplayName = "C:\\Apps,\"quoted\".exe",
            AppPath = "-2+3",
            LocalEndpoint = "127.0.0.1:50000,evil",
        };

        var csv = HistoryEventExport.ToCsv([row, quoted]);
        var lines = csv.Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries);

        Assert.Equal(HistoryEventExport.CsvHeader, lines[0]);
        Assert.Contains("'=cmd|'/C calc'!A0", lines[1], StringComparison.Ordinal);
        Assert.Contains("\"'  +SUM(1,2)\"", lines[1], StringComparison.Ordinal);
        Assert.Contains("\"C:\\Apps,\"\"quoted\"\".exe\"", lines[2], StringComparison.Ordinal);
        Assert.Contains("'-2+3", lines[2], StringComparison.Ordinal);
        Assert.Contains("\"127.0.0.1:50000,evil\"", lines[2], StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("\u00A0=1+1")]
    [InlineData("\uFEFF=1+1")]
    [InlineData("\u200B=1+1")]
    [InlineData("\u2003+SUM(1,2)")]
    [InlineData("\u000B-2+3")]
    [InlineData("\u000C@SUM(1,2)")]
    public void Csv_export_neutralizes_formulas_hidden_behind_unicode_padding(string payload)
    {
        var escaped = HistoryEventExport.EscapeCsvField(payload);

        Assert.Contains("'" + payload, escaped, StringComparison.Ordinal);
    }

    [Fact]
    public void Csv_export_keeps_ordinary_unicode_text_unmodified()
    {
        Assert.Equal("\u00A0hello", HistoryEventExport.EscapeCsvField("\u00A0hello"));
        Assert.Equal("caf\u00E9 note", HistoryEventExport.EscapeCsvField("caf\u00E9 note"));
    }

    [Fact]
    public void Empty_history_exports_an_empty_array()
    {
        var json = HistoryEventExport.ToJson([], DateTimeOffset.UnixEpoch);

        using var document = JsonDocument.Parse(json);
        Assert.Equal(0, document.RootElement.GetProperty("count").GetInt32());
        Assert.Equal(0, document.RootElement.GetProperty("events").GetArrayLength());
    }
}
