// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class RegexLatencyR93Tests
{
    private const int InputLength = 64 * 1024;

    private static string RepeatTo(string token, int length = InputLength)
    {
        var sb = new System.Text.StringBuilder(length + token.Length);
        while (sb.Length < length)
        {
            sb.Append(token);
        }

        return sb.ToString(0, length);
    }

    [Fact]
    public void Trader_shield_parsing_handles_64kb_adversarial_yaml_and_false_states()
    {
        var newlines = new string('\n', InputLength);
        var indented = RepeatTo("  x\n");
        var traderNoEnabled = " trader:\n" + RepeatTo("  wallet:\n");

        var sw = Stopwatch.StartNew();
        Assert.False(TraderShieldProvisioner.IsEnabled(newlines));
        Assert.False(TraderShieldProvisioner.IsEnabled(indented));
        Assert.False(TraderShieldProvisioner.IsEnabled(traderNoEnabled));
        Assert.False(TraderShieldProvisioner.IsEnabled(
            "plugins:\n  entries:\n    blackbox:\n      shields:\n        trader:\n          enabled: false\n"));
        Assert.True(TraderShieldProvisioner.IsEnabled(
            "plugins:\n  entries:\n    blackbox:\n      shields:\n        trader:\n          enabled: true\n"));
        sw.Stop();

        Assert.True(sw.ElapsedMilliseconds < 250, $"trader YAML checks took {sw.ElapsedMilliseconds}ms");
    }

    [Fact]
    public void Multiline_yaml_helpers_are_linear_on_64kb_adversarial_inputs()
    {
        var newlines = new string('\n', InputLength);
        var indented = RepeatTo("  x\n");

        var sw = Stopwatch.StartNew();
        Assert.False(HermesConfigLocation.IsBlockMode(newlines));
        Assert.False(HermesConfigLocation.IsBlockMode(indented));
        Assert.Equal(indented, HermesConfigLocation.ApplyMode(indented, "block"));
        Assert.False(HermesPluginSettings.HasLoadTimeout(newlines));
        Assert.False(HermesPluginSettings.HasLoadTimeout(indented));
        Assert.True(HermesConfigLocation.IsBlockMode("plugins:\n  blackbox:\n    mode: block\n"));
        Assert.True(HermesPluginSettings.HasLoadTimeout("plugins:\n  load_timeout_seconds: 120\n"));
        Assert.Contains(
            "mode: audit",
            HermesConfigLocation.ApplyMode("plugins:\n  blackbox:\n    mode: block\n", "audit"),
            StringComparison.Ordinal);
        sw.Stop();

        Assert.True(sw.ElapsedMilliseconds < 250, $"multiline YAML helpers took {sw.ElapsedMilliseconds}ms");
    }

    [Fact]
    public void Gateway_inspection_completes_on_64kb_repeated_begin_marker_and_hex_like_inputs()
    {
        var gateway = new LockTierGatewayEngine(
            new Uri("https://example.openai.azure.com"),
            mode: "block",
            redactSecrets: true,
            runtimeShields: new RuntimeShieldsCatalog(),
            bloom: null);
        var repeatedBegin = RepeatTo("-----BEGIN PRIVATE KEY-----");
        var repeatedPgp = RepeatTo("-----BEGIN PGP PRIVATE KEY BLOCK-----");
        var repeatedA = new string('a', InputLength);
        var hexLike = "postgres://a:" + new string('b', InputLength - 13);

        var sw = Stopwatch.StartNew();
        _ = gateway.InspectOutboundPayload(repeatedBegin, "/v1/chat/completions");
        _ = gateway.InspectOutboundPayload(repeatedPgp, "/v1/chat/completions");
        _ = gateway.InspectOutboundPayload(repeatedA, "/v1/chat/completions");
        _ = gateway.InspectOutboundPayload(hexLike, "/v1/chat/completions");
        sw.Stop();

        Assert.True(sw.ElapsedMilliseconds < 1500, $"gateway 64KB adversarial inspection took {sw.ElapsedMilliseconds}ms");
    }
}
