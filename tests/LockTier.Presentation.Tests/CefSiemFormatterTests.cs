// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class CefSiemFormatterTests
{
    [Fact]
    public void FormatDetection_ProducesValidCefAndEscapesInjectionCharacters()
    {
        var line = CefSiemFormatter.FormatDetection(
            signatureId: "LT-NEURAL|1",
            name: "MCP Tool Abuse\r\nInjected=1",
            severity: 9,
            action: "BLOCKED",
            category: "mcp_tool_abuse",
            appName: @"C:\Users\alice\cursor.exe",
            detail: "Attempted exfil key=sk-secret12345678901234567890",
            timestampUtc: DateTimeOffset.FromUnixTimeMilliseconds(1766620800000));

        Assert.StartsWith("CEF:0|OpenDKG|LockTier|1.3|LT-NEURAL\\|1|MCP Tool Abuse  Injected=1|9|", line, StringComparison.Ordinal);
        Assert.DoesNotContain("\r", line, StringComparison.Ordinal);
        Assert.DoesNotContain("\n", line, StringComparison.Ordinal);
        Assert.DoesNotContain("alice", line, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("sk-secret12345678901234567890", line, StringComparison.Ordinal);
        Assert.Contains("act=blocked", line, StringComparison.Ordinal);
        Assert.Contains("cat=mcp_tool_abuse", line, StringComparison.Ordinal);
        Assert.Contains("key\\=", line, StringComparison.Ordinal);
    }
}
