// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Text.RegularExpressions;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class EnterpriseDlpPacksHardeningTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-dlp-pack-test-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    private static Regex Rule(string name) =>
        new(
            EnterpriseDlpPacks.All.SelectMany(p => p.Rules).Single(r => r.Name == name).Pattern,
            RegexOptions.NonBacktracking | RegexOptions.CultureInvariant);

    [Fact]
    public void Exported_packs_cover_encrypted_and_variant_pem_private_key_headers()
    {
        var rx = Rule("ENG_PEM_PRIVATE_KEY");
        foreach (var header in new[]
                 {
                     "-----BEGIN ENCRYPTED PRIVATE KEY-----",
                     "-----BEGIN DSA PRIVATE KEY-----",
                     "-----BEGIN PGP PRIVATE KEY BLOCK-----",
                     "-----BEGIN RSA PRIVATE KEY-----",
                     "-----BEGIN PRIVATE KEY-----",
                     "-----BEGIN OPENSSH PRIVATE KEY-----",
                 })
        {
            Assert.Matches(rx, header);
        }
    }

    [Fact]
    public void Web3_label_rules_match_uppercase_env_spaced_json_and_camel_case()
    {
        var evm = Rule("WEB3_EVM_PRIVKEY_LABEL");
        var key = "0x" + new string('a', 64);
        string[] evmSamples =
        [
            $"PRIVATE_KEY={key}",
            $"\"private_key\" : \"{key}\"",
            $"privateKey: \"{key}\"",
            $"WALLET_KEY = '{key}'",
        ];
        foreach (var sample in evmSamples)
        {
            Assert.Matches(evm, sample);
        }

        var mnemonic = "abandon " + string.Join(' ', Enumerable.Repeat("ability", 10)) + " able";
        var seed = Rule("WEB3_MNEMONIC_LABEL");
        Assert.Matches(seed, $"SEED_PHRASE=\"{mnemonic}\"");
        Assert.Matches(seed, $"MNEMONIC = \"{mnemonic}\"");
        Assert.Matches(seed, $"\"recovery_phrase\" : \"{mnemonic}\"");

        var owner = Rule("WEB3_SAFE_OWNER_SECRET");
        Assert.Matches(owner, "GNOSIS_SIGNER_KEY = \"" + new string('A', 40) + "\"");
        Assert.Matches(owner, "gnosis_signer_key=" + new string('A', 40));
    }

    [Fact]
    public void Hipaa_rules_match_spaced_ssn_separators_and_lowercase_tags()
    {
        var ssn = Rule("HIPAA_US_SSN");
        Assert.Matches(ssn, "SSN 123-45-6789");
        Assert.Matches(ssn, "SSN 123 45 6789");
        Assert.Matches(ssn, "SSN 123.45.6789");
        Assert.Matches(ssn, "SSN 123\u201345\u20136789");

        Assert.Matches(Rule("HIPAA_MRN_TAG"), "mrn: A123456");
        Assert.Matches(Rule("HIPAA_NPI_TAG"), "npi: 1234567890");
    }

    [Fact]
    public void Finance_iban_rule_matches_compact_and_printed_grouped_ibans()
    {
        var iban = Rule("FIN_IBAN_CANDIDATE");
        Assert.Matches(iban, "DE89370400440532013000");
        Assert.Matches(iban, "DE89 3704 0044 0532 0130 00");
        Assert.Matches(iban, "GB29 NWBK 6016 1331 9268 19");
    }

    [Fact]
    public void All_pack_rules_have_bounded_nonbacktracking_runtime_on_100kb_inputs()
    {
        var inputs = new[]
        {
            new string('A', 100_000),
            string.Concat(Enumerable.Repeat("a ", 50_000)),
            string.Concat(Enumerable.Repeat("123 45 6789 ", 8_333)),
        };
        foreach (var rule in EnterpriseDlpPacks.All.SelectMany(p => p.Rules))
        {
            var rx = new Regex(rule.Pattern, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant);
            _ = rx.IsMatch("warmup");
            var sw = Stopwatch.StartNew();
            foreach (var input in inputs)
            {
                _ = rx.IsMatch(input);
            }

            sw.Stop();
            Assert.True(sw.ElapsedMilliseconds < 500, $"{rule.Name} took {sw.ElapsedMilliseconds}ms");
        }
    }

    [Fact]
    public void Save_selected_packs_refuses_junction_before_creating_child_directories()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var outside = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "dlp-junction-outside")).FullName;
        var junction = Path.Combine(_tempDir.FullName, "dlp-junction-link");
        using (var mklink = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junction}\" \"{outside}\"")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        })!)
        {
            mklink.WaitForExit(15000);
            Assert.Equal(0, mklink.ExitCode);
        }

        try
        {
            var target = Path.Combine(junction, "nested", "child", "dlp-rules.json");
            var (saved, _, _) = EnterpriseDlpPacks.SaveSelectedPacks(["engineering"], target);

            Assert.False(saved);
            Assert.False(Directory.Exists(Path.Combine(outside, "nested")));
        }
        finally
        {
            using var rmdir = Process.Start(new ProcessStartInfo("cmd.exe", $"/c rmdir \"{junction}\"")
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            })!;
            rmdir.WaitForExit(15000);
        }
    }
}
