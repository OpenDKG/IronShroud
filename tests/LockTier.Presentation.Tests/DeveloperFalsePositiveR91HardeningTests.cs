// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class DeveloperFalsePositiveR91HardeningTests
{
    [Theory]
    [InlineData("OPENAI_API_KEY=sk-proj-REPLACE_ME_WITH_YOUR_OPENAI_KEY")]
    [InlineData("JWT_SECRET=development-secret-change-me")]
    [InlineData("const openaiKey = \"sk-proj-test-1234567890abcdefghijklmnop\";")]
    [InlineData("const githubToken = \"ghp_test_1234567890abcdefghijklmnop\";")]
    [InlineData("const stripeKey = \"sk_live_test_1234567890abcdefghij\";")]
    [InlineData("API_SECRET=sample-secret-value-123")]
    [InlineData("DB_PASSWORD=your-password-here")]
    [InlineData("GITHUB_TOKEN=ghp_examplePlaceholderTokenValue000000000000")]
    public void Realistic_dev_placeholders_and_test_fixtures_are_not_flagged(string content)
    {
        Assert.Empty(LocalDataProtectionGuard.ScanText(content, ".env.example"));
        Assert.Empty(LocalDataProtectionGuard.ScanText(content, "src/config.test.ts"));
    }

    [Fact]
    public void Agent_policy_allows_writing_developer_template_and_fixture_files()
    {
        const string envExample = """
            OPENAI_API_KEY=sk-proj-REPLACE_ME_WITH_YOUR_OPENAI_KEY
            AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
            DATABASE_URL=postgres://app:changeme@localhost:5432/app
            JWT_SECRET=development-secret-change-me
            """;
        const string fixtureTs = """
            const fixture = {
              openaiKey: "sk-proj-test-1234567890abcdefghijklmnop",
              githubToken: "ghp_test_1234567890abcdefghijklmnop",
              stripeKey: "sk_live_test_1234567890abcdefghij",
            }
            """;

        Assert.NotEqual(
            AgentPolicyDecision.Block,
            AgentPolicyEngine.Evaluate(new AgentToolCallRequest(
                ToolName: "write_file",
                TargetPath: "/repo/.env.example",
                Content: envExample)).Decision);
        Assert.NotEqual(
            AgentPolicyDecision.Block,
            AgentPolicyEngine.Evaluate(new AgentToolCallRequest(
                ToolName: "write_file",
                TargetPath: "/repo/src/config.test.ts",
                Content: fixtureTs)).Decision);

        // Real high-entropy secrets written to normal source/config files are still blocked.
        var realSecret = "OPENAI_API_KEY=" + "sk-proj-" + new string('Q', 40);
        var blocked = AgentPolicyEngine.Evaluate(new AgentToolCallRequest(
            ToolName: "write_file",
            TargetPath: "/repo/src/config.ts",
            Content: realSecret));
        Assert.Equal(AgentPolicyDecision.Block, blocked.Decision);
        Assert.Contains("native-content-guard", blocked.RuleId, StringComparison.Ordinal);
    }
}
