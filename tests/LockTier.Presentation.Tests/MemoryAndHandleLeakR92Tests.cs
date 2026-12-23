// SPDX-License-Identifier: GPL-3.0-or-later
using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using LockTier.Contracts.Threat;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

[CollectionDefinition("R92ProcessMetrics", DisableParallelization = true)]
public sealed class R92ProcessMetricsDefinition
{
}

[Collection("R92ProcessMetrics")]
public sealed class MemoryAndHandleLeakR92Tests : IDisposable
{
    private const int Iterations = 10_000;
    private const int WarmupIterations = 500;

    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r92-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    private static long SnapshotHeap()
    {
        GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
        GC.WaitForPendingFinalizers();
        GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
        return GC.GetTotalMemory(forceFullCollection: true);
    }

    private static int CurrentHandles()
    {
        using var process = Process.GetCurrentProcess();
        process.Refresh();
        return process.HandleCount;
    }

    [Fact]
    public void Ten_thousand_iterations_across_scanners_keep_heap_and_handles_bounded()
    {
        var bloomRaw = new byte[LockTierGuardBloomFilter.HeaderSize + 128];
        Encoding.ASCII.GetBytes("TBB1").CopyTo(bloomRaw, 0);
        BinaryPrimitives.WriteUInt32BigEndian(bloomRaw.AsSpan(4, 4), 1024);
        BinaryPrimitives.WriteUInt32BigEndian(bloomRaw.AsSpan(8, 4), 4);
        BinaryPrimitives.WriteUInt64BigEndian(bloomRaw.AsSpan(12, 8), 0);
        var bloom = LockTierGuardBloomFilter.FromBytes(bloomRaw);

        var dlpContent = string.Join('\n', [
            "# README",
            "export OPENAI_API_KEY=sk-proj-REPLACE_ME_WITH_YOUR_OPENAI_KEY",
            "GITHUB_TOKEN=ghp_" + new string('A', 36),
            "DATABASE_URL=postgres://admin:SuperSecretPass123@db.prod.internal:5432/prod",
            "-----BEGIN RSA PRIVATE KEY-----",
            "MIIEowIBAAKCAQEAuZ8Tk3",
        ]);
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes("Start-Process calc"));
        var encodedCommand = "powershell -NoProfile -EncodedCommand " + encoded;
        var benignArgs = "{\"address\":\"0x1111111111111111111111111111111111111111\"}";
        var x402Payload = "{\"value\":\"1000\",\"asset\":\"USDC\",\"to\":\"0x1111111111111111111111111111111111111111\"}";
        var x402Header = Convert.ToBase64String(Encoding.UTF8.GetBytes(x402Payload));
        var headersPaid = new (string Name, string Value)[] { ("X-PAYMENT", x402Header) };
        var headersNoPayment = new (string Name, string Value)[] { ("Accept", "application/json") };
        var policy = new AgentPaymentGuardPolicy
        {
            Mode = "enforce",
            MaxPerTxUsd = 1.00m,
            MaxPerHourUsd = 100_000m,
            MaxPerDayUsd = 100_000m,
            MaxTxPerMinute = 100_000,
            Max402ChallengesPerMinute = 100_000,
        };
        var engine = new AgentPaymentGuardEngine(policy, new PaymentSpendLedger(_tempDir.FullName));
        var paymentUri = new Uri("https://api.example/v1/paid");
        var toolOk = 0;
        var ledgerAllowed = 0;

        void OneIteration(int i)
        {
            _ = LocalDataProtectionGuard.ScanText(dlpContent, "r92.dlp");
            _ = LocalDataProtectionGuard.StripInvisibleCharacters("safe\u200Btext\u200Dhere");

            var normalized = CommandDeobfuscator.NormalizeAndDecode(encodedCommand);
            _ = CommandDeobfuscator.EvaluateNormalized(normalized);
            _ = CommandDeobfuscator.NormalizeAndDecode("git status --short");

            _ = AgentPolicyEngine.Evaluate(new AgentToolCallRequest(ToolName: "bash", CommandLine: "git status --short"));
            _ = AgentPolicyEngine.Evaluate(new AgentToolCallRequest(
                ToolName: "write_file",
                TargetPath: "/repo/src/note.md",
                Content: "Use OPENAI_API_KEY=sk-proj-REPLACE_ME_WITH_YOUR_OPENAI_KEY for local dev."));

            _ = bloom.MightContain("dep:npm:package-" + (i % 256).ToString(CultureInfo.InvariantCulture));

            if (engine.EvaluateMcpToolCall("mcp", "eth_getBalance", benignArgs).Allowed)
            {
                toolOk++;
            }

            if (i % 100 == 0)
            {
                if (engine.EvaluateOutboundHttpPayment(paymentUri, headersPaid).Allowed)
                {
                    ledgerAllowed++;
                }
            }
            else
            {
                _ = engine.EvaluateOutboundHttpPayment(paymentUri, headersNoPayment);
            }
        }

        for (var i = 0; i < WarmupIterations; i++)
        {
            OneIteration(i);
        }

        var heapBefore = SnapshotHeap();
        var handlesBefore = CurrentHandles();
        toolOk = 0;
        ledgerAllowed = 0;

        for (var i = 0; i < Iterations; i++)
        {
            OneIteration(i);
        }

        var heapAfter = SnapshotHeap();
        var handlesAfter = CurrentHandles();

        Assert.Equal(Iterations, toolOk);
        Assert.InRange(ledgerAllowed, 1, Iterations / 100);
        Assert.True(
            heapAfter - heapBefore < 2L * 1024 * 1024,
            $"heap grew by {heapAfter - heapBefore} bytes after {Iterations} iterations");
        Assert.True(
            Math.Abs(handlesAfter - handlesBefore) <= 16,
            $"handle count changed from {handlesBefore} to {handlesAfter} after {Iterations} iterations");
    }
}
