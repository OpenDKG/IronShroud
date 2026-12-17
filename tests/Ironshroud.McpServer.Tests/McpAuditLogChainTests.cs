// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using Xunit;

namespace Ironshroud.McpServer.Tests;

public sealed class McpAuditLogChainTests
{
    [Fact]
    public void Audit_log_chains_sha256_hashes_and_detects_tampering()
    {
        var tempPath = Path.Combine(Path.GetTempPath(), $"ironshroud-mcp-audit-{Guid.NewGuid():N}.jsonl");
        var originalResolver = McpAuditLog.AuditPathResolver;
        try
        {
            McpAuditLog.AuditPathResolver = () => tempPath;

            McpAuditLog.Record("get_status", "ok", 12);
            McpAuditLog.Record("list_connections", "ok", 18);
            McpAuditLog.Record("check_domain", "denied", 5);

            Assert.True(McpAuditLog.VerifyChain(tempPath));

            // Tampering with an outcome in the middle of the log breaks the chain.
            var lines = File.ReadAllLines(tempPath);
            Assert.Equal(3, lines.Length);
            lines[1] = lines[1].Replace("\"ok\"", "\"forged\"", StringComparison.Ordinal);
            File.WriteAllLines(tempPath, lines);

            Assert.False(McpAuditLog.VerifyChain(tempPath));
        }
        finally
        {
            McpAuditLog.AuditPathResolver = originalResolver;
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
            }
        }
    }
}
