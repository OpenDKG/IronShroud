// SPDX-License-Identifier: GPL-3.0-or-later
using Ironshroud.Presentation;
using Xunit;

namespace Ironshroud.UI.Avalonia.Tests;

/// <summary>
/// Regression tests for the part-22 false-positive audit (K114/K117/K119/K120/K121).
/// Benign documentation/placeholder content must stay clean; real secrets must still be caught.
/// </summary>
public sealed class FalsePositiveAuditPart22Tests
{
    [Theory]
    [InlineData("AWS docs example from README: AKIAIOSFODNN7EXAMPLE")]
    [InlineData("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")]
    [InlineData("export OPENAI_API_KEY=sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")]
    [InlineData("token ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx (replace with yours)")]
    [InlineData("GitLab CI variable example: glpat-xxxxxxxxxxxxxxxxxxxx")]
    [InlineData("Local dev: postgres://postgres:postgres@localhost:5432/appdb")]
    [InlineData("curl -H \"Authorization: Bearer YOUR_ACCESS_TOKEN_GOES_HERE_123\" https://api")]
    [InlineData("README: private key files start with -----BEGIN PRIVATE KEY----- and end with END")]
    [InlineData("docker-compose: environment: DB_PASSWORD=changeme123")]
    [InlineData("Slack token example: xoxb" + "-123456789012-1234567890123-EXAMPLEPLACEHOLDER")]
    [InlineData("jwt.io: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")]
    public void Documentation_and_placeholder_samples_are_not_secrets(string text)
    {
        Assert.Empty(LocalDataProtectionGuard.ScanText(text, "README.md"));
    }

    [Fact]
    public void Real_looking_secrets_are_still_detected()
    {
        var content = string.Join("\n", [
            "AKIAZ7Q3M9P2L4X8N6R1",
            "ghp_" + new string('A', 36),
            "postgres://admin:SuperSecretPass123@db.prod.internal:5432/prod",
            "-----BEGIN RSA PRIVATE KEY-----",
            "MIIEowIBAAKCAQEAuZ8Tk3",
        ]);

        var findings = LocalDataProtectionGuard.ScanText(content, ".env");
        Assert.Contains(findings, f => f.SecretType == "AWS Access Key ID");
        Assert.Contains(findings, f => f.SecretType == "GitHub Personal Access Token");
        Assert.Contains(findings, f => f.SecretType == "Database Connection String");
        Assert.Contains(findings, f => f.SecretType == "PEM Private Key");
    }

    [Theory]
    [InlineData("login.microsoftonline.com")]
    [InlineData("login.microsoftonline.us")]
    [InlineData("login.partner.microsoftonline.cn")]
    [InlineData("login.microsoft.com")]
    [InlineData("login.live.com")]
    public void Official_microsoft_login_hosts_are_not_phishing(string host)
    {
        var match = LocalThreatHeuristics.EvaluateIndicator($"ioc:domain:{host}");
        Assert.True(match is null || match.PolicyCategory != "security:phishing", $"{host} was flagged as phishing.");
    }

    [Fact]
    public void Lookalike_brand_phishing_is_still_flagged()
    {
        var match = LocalThreatHeuristics.EvaluateIndicator("ioc:domain:login.evil-metamask.xyz");
        Assert.NotNull(match);
        Assert.Equal("security:phishing", match!.PolicyCategory);
    }

    [Fact]
    public void Plain_php_include_and_markdown_recovery_doc_do_not_trigger_ransomware_alert()
    {
        var root = Path.Combine(Path.GetTempPath(), "ironshroud-k121-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var inc = Path.Combine(root, "header.inc");
            File.WriteAllText(inc, "<?php echo 'header'; ?>");
            var doc = Path.Combine(root, "how_to_recover.md");
            File.WriteAllText(doc, "# How to recover your dev database");

            using var watcher = new AntiRansomwareWatcher(_ => { }, [root]);
            Assert.Empty(watcher.EvaluateFileEvents(inc, isRename: false));
            Assert.Empty(watcher.EvaluateFileEvents(doc, isRename: false));

            // Renaming a real file to a ransomware extension still alerts.
            Assert.NotEmpty(watcher.EvaluateFileEvents(Path.Combine(root, "invoice.docx.lockbit"), isRename: true));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }
}
