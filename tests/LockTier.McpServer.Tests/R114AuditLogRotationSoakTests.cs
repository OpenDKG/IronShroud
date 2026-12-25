// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using Xunit;

namespace LockTier.McpServer.Tests;

public sealed class R114AuditLogRotationSoakTests
{
    [Fact]
    public void Audit_log_4000_appends_stay_bounded_and_fast_and_chain_verifies()
    {
        var tempPath = Path.Combine(Path.GetTempPath(), $"locktier-mcp-audit-r114-{Guid.NewGuid():N}.jsonl");
        var originalResolver = McpAuditLog.AuditPathResolver;
        try
        {
            McpAuditLog.AuditPathResolver = () => tempPath;
            var sw = Stopwatch.StartNew();
            for (var i = 0; i < 4000; i++)
            {
                McpAuditLog.Record("get_status", "ok", 5);
            }

            sw.Stop();
            Assert.True(McpAuditLog.VerifyChain(tempPath));
            Assert.True(new FileInfo(tempPath).Length <= 600 * 1024, $"audit log grew to {new FileInfo(tempPath).Length} bytes");
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10), $"4000 audit entries took {sw.Elapsed.TotalSeconds:F1}s");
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
