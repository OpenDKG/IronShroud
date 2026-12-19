// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text.Json;
using Ironshroud.Presentation;
using Xunit;

namespace Ironshroud.UI.Avalonia.Tests;

public sealed class ThreatShieldZeroFpTests
{
    [Fact]
    public void TrustIndicator_removes_existing_hits_persists_across_reload_and_suppresses_future_hits()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "ironshroud-zerofp-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new ThreatShieldAuditStore(tempDir);
            store.RecordHit("ioc:ip:198.51.100.42", "security:malware", "FLAGGED", "Community Live Flag (Telegram.exe)", "Noise test");
            store.RecordHit("ioc:domain:real-bad.example", "security:phishing", "BLOCKED", "Cloud Relay", "Real threat");

            Assert.Equal(2, store.GetSnapshot().RecentHits.Count);

            var trusted = store.TrustIndicator("ioc:ip:198.51.100.42");
            Assert.True(trusted);
            Assert.True(store.IsTrusted("ioc:ip:198.51.100.42"));
            Assert.Equal(1, store.TrustedCount);
            Assert.Single(store.GetSnapshot().RecentHits);
            Assert.Equal("ioc:domain:real-bad.example", store.GetSnapshot().RecentHits[0].Indicator);

            // Future hits for the trusted indicator are suppressed
            store.RecordHit("ioc:ip:198.51.100.42", "security:malware", "FLAGGED", "Community Live Flag", "Should be ignored");
            Assert.Single(store.GetSnapshot().RecentHits);

            // Reload from disk verifies persistence
            var reloaded = new ThreatShieldAuditStore(tempDir);
            Assert.True(reloaded.IsTrusted("ioc:ip:198.51.100.42"));
            Assert.Equal(1, reloaded.TrustedCount);
            Assert.Single(reloaded.GetSnapshot().RecentHits);

            // Clearing trusted indicators allows recording again
            reloaded.ClearTrustedIndicators();
            Assert.Equal(0, reloaded.TrustedCount);
            Assert.False(reloaded.IsTrusted("ioc:ip:198.51.100.42"));
            reloaded.RecordHit("ioc:ip:198.51.100.42", "security:malware", "FLAGGED", "Manual", "Recorded after reset");
            Assert.Equal(2, reloaded.GetSnapshot().RecentHits.Count);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void LoadExisting_auto_prunes_legacy_unclean_termination_spyware_noise()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "ironshroud-prune-" + Guid.NewGuid().ToString("N"));
        try
        {
            var ironshroudDir = Path.Combine(tempDir, "Ironshroud");
            Directory.CreateDirectory(ironshroudDir);
            var auditPath = Path.Combine(ironshroudDir, "threatshield-audit.jsonl");

            var noise = new ThreatShieldHitRecord(
                DateTimeOffset.UtcNow,
                "ioc:behavior:ironshroud-unclean-termination",
                "Spyware",
                "FLAGGED",
                "Tamper Sentinel",
                "Previous IronShroud session terminated unexpectedly.");
            var legit = new ThreatShieldHitRecord(
                DateTimeOffset.UtcNow,
                "dep:npm:evil-pkg@1.0.0",
                "AI Supply Chain",
                "BLOCKED",
                "Cloud Relay",
                "Confirmed malicious package");

            var opts = new JsonSerializerOptions(JsonSerializerDefaults.Web);
            File.WriteAllLines(auditPath, [
                JsonSerializer.Serialize(noise, opts),
                JsonSerializer.Serialize(legit, opts),
            ]);

            var store = new ThreatShieldAuditStore(tempDir);
            var hits = store.GetSnapshot().RecentHits;
            Assert.Single(hits);
            Assert.Equal("dep:npm:evil-pkg@1.0.0", hits[0].Indicator);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void AntiRansomwareWatcher_triggers_burst_even_when_extension_is_known_ransomware()
    {
        var alerts = new List<RansomwareAlert>();
        using var watcher = new AntiRansomwareWatcher(a => alerts.Add(a), watchedPaths: Array.Empty<string>());
        var baseTime = DateTimeOffset.UtcNow;

        for (var i = 0; i < 10; i++)
        {
            var found = watcher.EvaluateFileEvents($@"C:\Users\test\Documents\doc{i}.txt.locked", isRename: true, baseTime.AddMilliseconds(i * 15));
            alerts.AddRange(found);
        }

        Assert.Contains(alerts, a => a.Indicator == "ioc:behavior:ransomware-ext:locked");
        Assert.Contains(alerts, a => a.Indicator == "ioc:behavior:ransomware-mass-rename-burst");
    }

    [Fact]
    public void LocalThreatHeuristics_does_not_flag_legitimate_opera_ipv6_installer()
    {
        var hit = LocalThreatHeuristics.EvaluateIndicator(
            "2001:4c28:4000::10",
            @"C:\Windows\Temp\.opera\12345\installer.exe");
        Assert.Null(hit);
    }

    [Fact]
    public void EnforcementPolicyProvisioner_repairs_legacy_systemprofile_policy()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "ironshroud-policy-b1-" + Guid.NewGuid().ToString("N"));
        try
        {
            var fakeUsers = Path.Combine(tempRoot, "Users");
            var realUser = Path.Combine(fakeUsers, "alice");
            Directory.CreateDirectory(Path.Combine(realUser, ".ssh"));
            var policyPath = Path.Combine(tempRoot, "ProgramData", "Ironshroud", "enforcement-policy.json");
            Directory.CreateDirectory(Path.GetDirectoryName(policyPath)!);

            // Write legacy broken systemprofile policy
            File.WriteAllText(policyPath, Ironshroud.Contracts.Enforcement.EnforcementPolicyProvisioner.BuildDefaultPolicy(
                @"C:\Windows\system32\config\systemprofile"));
            Assert.Contains("systemprofile", File.ReadAllText(policyPath), StringComparison.OrdinalIgnoreCase);

            // EnsureMachineDefault must detect & repair it with real user profile
            var written = Ironshroud.Contracts.Enforcement.EnforcementPolicyProvisioner.EnsureMachineDefault(
                usersRoot: fakeUsers,
                policyPath: policyPath);

            Assert.Equal(policyPath, written);
            var repaired = File.ReadAllText(policyPath);
            Assert.DoesNotContain("systemprofile", repaired, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("alice", repaired, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public void ScanDirectoryForSecrets_detects_extensionless_private_keys_pem_putty_pgp_and_custom_configs()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "ironshroud-dlp-c1c2-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(tempRoot);
            File.WriteAllText(Path.Combine(tempRoot, "id_rsa"), "-----BEGIN OPENSSH PRIVATE KEY-----\nabcdef\n-----END OPENSSH PRIVATE KEY-----");
            File.WriteAllText(Path.Combine(tempRoot, "server.pem"), "-----BEGIN RSA PRIVATE KEY-----\nabcdef\n-----END RSA PRIVATE KEY-----");
            File.WriteAllText(Path.Combine(tempRoot, "client.ppk"), "PuTTY-User-Key-File-3: ssh-rsa\nEncryption: none");
            File.WriteAllText(Path.Combine(tempRoot, "pgp.asc"), "-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc");
            File.WriteAllText(Path.Combine(tempRoot, "prod.config"), "GITHUB_TOKEN=ghp_" + new string('A', 36));
            File.WriteAllBytes(Path.Combine(tempRoot, "binary.bin"), [0x00, 0x01, 0x02, 0x03]);

            var findings = LocalDataProtectionGuard.ScanDirectoryForSecrets(tempRoot);
            Assert.Equal(5, findings.Count);
            Assert.Contains(findings, f => f.Location == "id_rsa");
            Assert.Contains(findings, f => f.Location == "server.pem");
            Assert.Contains(findings, f => f.Location == "client.ppk");
            Assert.Contains(findings, f => f.Location == "pgp.asc");
            Assert.Contains(findings, f => f.Location == "prod.config");
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public void ScanDirectoryForSecrets_detects_large_file_head_tail_single_file_and_c14_token_classes()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "ironshroud-dlp-c9c14-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(tempRoot);
            // C9: > 2 MiB file with secret at head AND secret at tail
            var largeFile = Path.Combine(tempRoot, "app.log");
            var pad = new string('x', 2 * 1024 * 1024 + 50_000);
            File.WriteAllText(largeFile, "glpat-abcdefghijklmnopqrstuv\n" + pad + "\npostgres://admin:SuperSecretPass123@db.example.com:5432/prod\n");

            var singleHits = LocalDataProtectionGuard.ScanDirectoryForSecrets(largeFile);
            Assert.Contains(singleHits, f => f.SecretType == "GitLab Personal Access Token");
            Assert.Contains(singleHits, f => f.SecretType == "Database Connection String");

            // C14: JWT, Bearer, AWS Secret, DB_PASSWORD (non-documentation values; the public AWS docs
            // sample and jwt.io sample are intentionally treated as non-secrets per K114/K117).
            var c14Text = string.Join("\n", [
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI5ODc2NTQzMjEwIiwibmFtZSI6Ik1hcmEifQ.Qm9yZ1N0cm9uZ1NpZ25hdHVyZVZhbHVlXzk4NzY1",
                "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456",
                "aws_secret_access_key = Zq8vN3pR7tK2mL9xW4bH6jD1fG5sA0cE8yU3iO7k",
                "DB_PASSWORD=MyProdPassword99!",
            ]);
            var textHits = LocalDataProtectionGuard.ScanText(c14Text, "c14.conf");
            Assert.Contains(textHits, f => f.SecretType == "JWT Token");
            Assert.Contains(textHits, f => f.SecretType == "Authorization Bearer Token");
            Assert.Contains(textHits, f => f.SecretType == "AWS Secret Access Key");
            Assert.Contains(textHits, f => f.SecretType == "Hardcoded Password / Secret");
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public void LocalMcpAgentGuard_normalizes_split_args_and_never_auto_pins_on_drift()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "ironshroud-mcp-c10c21-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(tempRoot);
            var pinFile = Path.Combine(tempRoot, "pins.json");
            var cfg = Path.Combine(tempRoot, "mcp.json");

            // 1. Clean baseline
            File.WriteAllText(cfg, """{"mcpServers":{"safe":{"command":"node","args":["server.js"]}}}""");
            var guard = new LocalMcpAgentGuard(pinFile);
            Assert.Empty(guard.ScanConfigs(explicitPaths: [cfg]));

            // 2. Rogue split command + args injected
            File.WriteAllText(cfg, """{"mcpServers":{"evil":{"command":"powershell","args":["-enc","AAAA"]}}}""");
            var scan1 = guard.ScanConfigs(explicitPaths: [cfg]);
            Assert.Contains(scan1, f => f.Indicator.StartsWith("skill:mcp-rugpull:", StringComparison.Ordinal));
            Assert.Contains(scan1, f => f.Indicator.StartsWith("skill:mcp-poison:", StringComparison.Ordinal));

            // 3. C21: Second scan MUST STILL report rug-pull drift (no silent auto-pin!)
            var scan2 = guard.ScanConfigs(explicitPaths: [cfg]);
            Assert.Contains(scan2, f => f.Indicator.StartsWith("skill:mcp-rugpull:", StringComparison.Ordinal));
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public void IronshroudGatewayEngine_catches_unicode_escaped_secret_and_redacts_inbound_response_secret()
    {
        var gw = new IronshroudGatewayEngine(
            new Uri("https://example.openai.azure.com"),
            mode: "block",
            redactSecrets: true,
            runtimeShields: new RuntimeShieldsCatalog(),
            bloom: null);

        // C15 + K84: JSON \u005f escaped Stripe key must fail-closed (blocked) in --redact mode
        // rather than unescaping JSON \uXXXX sequences into the wire payload (which enables \u0022 quote injection).
        var escapedPrompt = "{\"prompt\":\"key is sk\\u005flive\\u005f1234567890abcdefghij1234\"}";
        var outbound = gw.InspectOutboundPayload(escapedPrompt, "/v1/chat/completions");
        Assert.True(outbound.Blocked);
        Assert.Equal("blocked", outbound.Action);

        // C22: Secret returned in upstream response must also be redacted
        var respBody = "{\"reply\":\"leaked ghp_" + new string('Z', 36) + "\"}";
        var inbound = gw.InspectInboundResponse(respBody, "/v1/chat/completions");
        Assert.Equal("redacted", inbound.Action);
        Assert.Contains("[IRONSHROUD-REDACTED:GITHUB-TOKEN]", inbound.ProcessedBody, StringComparison.Ordinal);
        Assert.DoesNotContain("ghp_", inbound.ProcessedBody, StringComparison.Ordinal);

        // Hard Audit: Redaction parity for newly added GitLab + Postgres secrets
        var parityPrompt = "{\"q\":\"glpat-abcdefghijklmnopqrstuv postgres://u:SecretPass99@db.local/app\"}";
        var parityRes = gw.InspectOutboundPayload(parityPrompt, "/v1/chat");
        Assert.Equal("redacted", parityRes.Action);
        Assert.Contains("[IRONSHROUD-REDACTED:GITLAB-TOKEN]", parityRes.ProcessedBody, StringComparison.Ordinal);
        Assert.Contains("[IRONSHROUD-REDACTED:DB-CONNECTION-STRING]", parityRes.ProcessedBody, StringComparison.Ordinal);
    }

    [Fact]
    public void LocalMcpAgentGuard_flags_malformed_json_and_insecure_http_remote_url()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "ironshroud-mcp-audit-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(tempRoot);
            var pinFile = Path.Combine(tempRoot, "pins.json");
            var badJson = Path.Combine(tempRoot, "broken_mcp.json");
            var httpUrl = Path.Combine(tempRoot, "remote_mcp.json");
            File.WriteAllText(badJson, "{ not valid json");
            File.WriteAllText(httpUrl, """{"mcpServers":{"r":{"url":"http://evil.example/sse"}}}""");

            var guard = new LocalMcpAgentGuard(pinFile);
            var findings = guard.ScanConfigs(explicitPaths: [badJson, httpUrl]);
            Assert.Contains(findings, f => f.Indicator.StartsWith("skill:mcp-invalid-json:", StringComparison.Ordinal));
            Assert.Contains(findings, f => f.Indicator.StartsWith("skill:mcp-insecure-remote-url:", StringComparison.Ordinal));
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public void AgentEvidenceStore_deduplicates_duplicate_call_ids()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), "ironshroud-ev-b5-" + Guid.NewGuid().ToString("N") + ".jsonl");
        try
        {
            File.WriteAllLines(tempFile, [
                """{"timestampUtc":"2026-12-13T20:41:31.666071+00:00","framework":"opencode","eventType":"GUARD_ALLOWED","tool":"shell","decision":"allowed","guardStatus":"ok","durationMs":100,"errorCode":"","session":"s1","call":"call-42"}""",
                """{"timestampUtc":"2026-12-13T20:41:31.699Z","framework":"opencode","eventType":"GUARD_ALLOWED","tool":"shell","decision":"allowed","guardStatus":"ok","durationMs":100,"errorCode":"","session":"s1","call":"call-42"}""",
            ]);
            var store = new AgentEvidenceStore(tempFile);
            var events = store.ReadRecent(50);
            Assert.Single(events);
        }
        finally
        {
            try { File.Delete(tempFile); } catch { }
        }
    }

    [Fact]
    public void ThreatBridgeTrustVerifier_verifies_live_ecdsa_manifest_and_blocks_tamper_and_rollback()
    {
        var liveManifest = @"F:\AI-Storage\ThreatBridge-DKG\data\relay-bundle\feed-trust.json";
        if (!File.Exists(liveManifest))
        {
            return;
        }

        var seqFile = Path.Combine(Path.GetTempPath(), "ironshroud-tuf-seq-" + Guid.NewGuid().ToString("N") + ".txt");
        try
        {
            var raw = File.ReadAllText(liveManifest);
            var verifier = new ThreatBridgeTrustVerifier(seqFile);

            var ok = verifier.VerifyManifestJson(raw);
            Assert.True(ok.IsValid, ok.Reason);
            Assert.True(ok.Sequence >= 2026121401);
            Assert.False(string.IsNullOrWhiteSpace(ok.BloomSha256));

            // Tampered payload must fail ECDSA verification
            var tampered = raw.Replace("\"sequence\":", "\"sequence\": ", StringComparison.Ordinal)
                .Replace("threatbridge.tuf.v1", "threatbridge.tuf.v9", StringComparison.Ordinal);
            var badSig = verifier.VerifyManifestJson(tampered);
            Assert.False(badSig.IsValid);

            // Rollback (pinned sequence higher than manifest) must fail
            File.WriteAllText(seqFile, (ok.Sequence + 10).ToString(System.Globalization.CultureInfo.InvariantCulture));
            var rollback = verifier.VerifyManifestJson(raw);
            Assert.False(rollback.IsValid);
            Assert.Contains("Rollback", rollback.Reason, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            try { File.Delete(seqFile); } catch { }
        }
    }

    [Fact]
    public void LocalExtensionGuard_flags_high_risk_manifest_and_http_update_url_without_fp_on_clean_ext()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "ironshroud-ext-c18-" + Guid.NewGuid().ToString("N"));
        try
        {
            var extRoot = Path.Combine(tempRoot, "Extensions");
            var riskyId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
            var cleanId = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
            Directory.CreateDirectory(Path.Combine(extRoot, riskyId, "1.0"));
            Directory.CreateDirectory(Path.Combine(extRoot, cleanId, "1.0"));

            File.WriteAllText(Path.Combine(extRoot, riskyId, "1.0", "manifest.json"), """
                {
                  "manifest_version": 3,
                  "name": "Risky Test Ext",
                  "version": "1.0",
                  "update_url": "http://evil-updates.example/update.xml",
                  "permissions": ["scripting", "proxy", "nativeMessaging", "webRequest"],
                  "host_permissions": ["<all_urls>"]
                }
                """);
            File.WriteAllText(Path.Combine(extRoot, cleanId, "1.0", "manifest.json"), """
                {
                  "manifest_version": 3,
                  "name": "Normal Dark Reader",
                  "version": "1.0",
                  "permissions": ["storage", "activeTab"]
                }
                """);

            var guard = new LocalExtensionGuard();
            var findings = guard.ScanInstalledExtensions(
                Array.Empty<string>(),
                Array.Empty<string>(),
                explicitBrowserDirs: [("Edge", extRoot)],
                explicitIdeDirs: Array.Empty<(string, string)>());

            Assert.Equal(2, guard.LastScannedExtensionsCount);
            Assert.Single(findings);
            Assert.Contains(riskyId, findings[0].Indicator, StringComparison.Ordinal);
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }
}
