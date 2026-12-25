// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class R115C2ProtectedInfrastructureTests
{
    [Theory]
    [InlineData("malicious.workers.dev")]
    [InlineData("ioc:domain:malicious.workers.dev")]
    [InlineData("evil-site.workers.dev")]
    [InlineData("evil.vercel.app")]
    [InlineData("evil.pages.dev")]
    [InlineData("evil.netlify.app")]
    [InlineData("evil.r2.dev")]
    [InlineData("evil.azurewebsites.net")]
    [InlineData("evil.fly.dev")]
    [InlineData("evil.supabase.co")]
    [InlineData("evil.railway.app")]
    [InlineData("evil.render.com")]
    [InlineData("evil-slack.com")]
    [InlineData("slack.com.attacker.tld")]
    [InlineData("api.slack.com.attacker.tld")]
    [InlineData("evil-github.io")]
    [InlineData("github.io.evil.tld")]
    [InlineData("notgithub.com")]
    [InlineData("evilgithub.com")]
    [InlineData("github.com.evil.tld")]
    [InlineData("slack.com.evil.tld")]
    [InlineData("https://slack.com@attacker.tld/x")]
    [InlineData("https://slack.com:443@attacker.tld/x")]
    [InlineData("https://api.github.com:443@attacker.tld/x")]
    [InlineData("https://api.github.com@attacker.tld:8443/x")]
    [InlineData("https://attacker.tld/api.github.com")]
    [InlineData("https://attacker.tld/?next=api.github.com")]
    [InlineData("ioc:url:https://api.github.com@attacker.tld/x")]
    [InlineData("ioc:domain:slack.com.attacker.tld")]
    [InlineData("ioc:domain:malicious.workers.dev.")]
    [InlineData("https://attacker.tld\\@api.github.com/x")]
    [InlineData("https://api.github.com%2eattacker.tld/x")]
    public void Attacker_controlled_shared_hosting_and_typosquat_hosts_are_not_protected_infrastructure(string indicator)
    {
        Assert.False(LocalThreatHeuristics.IsProtectedInfrastructureIndicator(indicator), $"Unexpectedly protected: {indicator}");
    }

    [Theory]
    [InlineData("api.github.com")]
    [InlineData("ioc:domain:api.github.com")]
    [InlineData("github.com")]
    [InlineData("raw.githubusercontent.com")]
    [InlineData("API.GitHub.COM")]
    [InlineData("api.github.com.")]
    [InlineData("api.github.com\u3002")]
    [InlineData("ioc:domain:api.github.com.")]
    [InlineData("https://api.github.com/repos/x")]
    [InlineData("https://api.github.com:443/repos/x")]
    [InlineData("ioc:url:https://api.github.com/repos/x")]
    [InlineData("https://user:pass@api.github.com/repos/x")]
    [InlineData("api.github.com:443")]
    [InlineData("ioc:domain:api.github.com:443")]
    [InlineData("api.github.com?x=1")]
    [InlineData("slack.com")]
    [InlineData("api.slack.com")]
    [InlineData("app.vercel.app")]
    [InlineData("render.com")]
    [InlineData("www.render.com")]
    [InlineData("ioc:ip:149.154.165.96")]
    [InlineData("ioc:ip:2606:4700:4408::ac40:9bd1")]
    public void Legitimate_protected_infrastructure_hosts_remain_detected(string indicator)
    {
        Assert.True(LocalThreatHeuristics.IsProtectedInfrastructureIndicator(indicator), $"Expected protected: {indicator}");
    }

    [Theory]
    [InlineData("a9f8e7d6c5b4a39281706f5e4d3c2b1a.workers.dev")]
    [InlineData("a9f8e7d6c5b4a39281706f5e4d3c2b1a.vercel.app")]
    [InlineData("a9f8e7d6c5b4a39281706f5e4d3c2b1a.wicked-site.workers.dev")]
    [InlineData("a9f8e7d6c5b4a39281706f5e4d3c2b1a.evil.vercel.app")]
    public void Random_dga_or_tunnel_labels_under_shared_hosting_remain_detected(string domain)
    {
        Assert.False(LocalThreatHeuristics.IsProtectedInfrastructureIndicator($"ioc:domain:{domain}"));
        Assert.NotNull(LocalThreatHeuristics.EvaluateIndicator($"ioc:domain:{domain}"));
    }

    [Fact]
    public void Benign_shared_hosting_deployment_names_stay_zero_fp_without_becoming_trusted_infrastructure()
    {
        Assert.Null(LocalThreatHeuristics.EvaluateIndicator("ioc:domain:my-site-7a8b9c0d1e2f3a4b5c6d7e8f.pages.dev"));
        Assert.Null(LocalThreatHeuristics.EvaluateIndicator("ioc:domain:locktier-preview-8f9a7b6c5d4e3f2a1b0c9d8e.vercel.app"));
        Assert.False(LocalThreatHeuristics.IsProtectedInfrastructureIndicator("ioc:domain:locktier-preview-8f9a7b6c5d4e3f2a1b0c9d8e.vercel.app"));
        Assert.False(LocalThreatHeuristics.IsProtectedInfrastructureIndicator("ioc:domain:my-site-7a8b9c0d1e2f3a4b5c6d7e8f.pages.dev"));
    }
}
