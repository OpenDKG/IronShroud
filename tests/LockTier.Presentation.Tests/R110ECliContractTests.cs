// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using LockTier.Cli;
using LockTier.Contracts.Neural;
using Xunit;

namespace LockTier.Presentation.Tests;

/// <summary>
/// R110-E regressions for the cross-platform CLI's <c>neural</c> command contract and the
/// <c>total-scan --json</c> output sanitizer (no credential or API-key leakage from findings).
/// </summary>
public sealed class R110ECliContractTests
{
    [Fact]
    public void Neural_argument_parser_is_order_independent_and_accepts_both_bundle_forms()
    {
        Assert.True(NeuralCliArguments.TryParse(
            ["verify", "--bundle", "/tmp/bundle dir", "--json"], out var after, out var error));
        Assert.Null(error);
        Assert.Equal("verify", after.Subcommand);
        Assert.Equal("/tmp/bundle dir", after.BundleOverride);
        Assert.True(after.Json);

        Assert.True(NeuralCliArguments.TryParse(
            ["--json", "--bundle", "/tmp/bundle dir", "verify"], out var before, out _));
        Assert.Equal(after, before);

        Assert.True(NeuralCliArguments.TryParse(
            ["--bundle=/tmp/other", "VERIFY"], out var equalsForm, out _));
        Assert.Equal("verify", equalsForm.Subcommand);
        Assert.Equal("/tmp/other", equalsForm.BundleOverride);
        Assert.False(equalsForm.Json);

        Assert.True(NeuralCliArguments.TryParse([], out var defaultStatus, out _));
        Assert.Equal("status", defaultStatus.Subcommand);
        Assert.False(defaultStatus.Json);
    }

    [Fact]
    public void Neural_argument_parser_rejects_unknown_subcommands_missing_values_and_extra_tokens()
    {
        string[][] invalid =
        [
            ["frobnicate", "--json"],
            ["verify", "--bundle"],
            ["--bundle"],
            ["--bundle", "--json"],
            ["--bundle="],
            ["--bundle", ""],
            ["verify", "extra"],
            ["status", "--unknown"],
            ["enable", "--bundle", "-dash"],
        ];

        foreach (var args in invalid)
        {
            Assert.False(
                NeuralCliArguments.TryParse(args, out _, out var error),
                $"expected usage error for: {string.Join(' ', args)}");
            Assert.False(string.IsNullOrWhiteSpace(error));
            Assert.Contains("Usage: locktier neural", error, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Total_scan_output_redaction_removes_url_credentials_paths_queries_and_fragments()
    {
        const string leaked =
            "MCP server points to unencrypted remote HTTP endpoint " +
            "(http://alice:SuperSecretPassw0rd@mcp.example.test/sse?api_key=sk-live-DO-NOT-PRINT-123456) in .mcp.json";

        var redacted = CliOutputSanitizer.RedactUrls(leaked);

        Assert.Equal(
            "MCP server points to unencrypted remote HTTP endpoint (http://mcp.example.test/...?...) in .mcp.json",
            redacted);
        Assert.DoesNotContain("SuperSecretPassw0rd", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("api_key", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("sk-live", redacted, StringComparison.Ordinal);

        Assert.Equal(
            "declares an unencrypted HTTP update_url (http://host.test:8080/...?...).",
            CliOutputSanitizer.RedactUrls("declares an unencrypted HTTP update_url (http://host.test:8080/hook/token?token=abc)."));
        Assert.Equal(
            "https://example.test/...#...",
            CliOutputSanitizer.RedactUrls("https://example.test/path#access_token=abc"));
        Assert.Equal("plain text without a URL", CliOutputSanitizer.RedactUrls("plain text without a URL"));
        Assert.Equal(string.Empty, CliOutputSanitizer.RedactUrls(null));
    }

    [Fact]
    public void Neural_settings_store_reports_failure_when_settings_path_is_blocked()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"r110e-neural-store-{Guid.NewGuid():N}");
        var blockedPath = Path.Combine(tempRoot, "LockTier", "neural-guard-settings.json");
        Directory.CreateDirectory(blockedPath);
        try
        {
            var store = new NeuralGuardSettingsStore(tempRoot);
            Assert.Equal(blockedPath, store.SettingsPath);
            Assert.False(store.Save(new NeuralGuardSettings(Enabled: true)));
            Assert.False(store.Load().Enabled);
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }
}
