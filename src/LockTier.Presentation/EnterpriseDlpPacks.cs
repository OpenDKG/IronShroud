// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace LockTier.Presentation;

public sealed record EnterpriseDlpPackRule(
    string Name,
    string Severity,
    string Pattern);

public sealed record EnterpriseDlpPack(
    string Id,
    string Title,
    string Subtitle,
    string ComplianceTags,
    IReadOnlyList<EnterpriseDlpPackRule> Rules);

/// <summary>
/// Curated, ReDoS-proof (<see cref="RegexOptions.NonBacktracking"/>) industry DLP policy packs
/// for LockTier Enterprise. Selected packs export cleanly to <c>dlp-rules.json</c> for
/// <see cref="EnterpriseDlpEngine"/> and <c>locktier gateway --dlp-rules</c>.
/// </summary>
public static class EnterpriseDlpPacks
{
    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };

    public static IReadOnlyList<EnterpriseDlpPack> All { get; } =
    [
        new EnterpriseDlpPack(
            Id: "engineering",
            Title: "Engineering & Source Code IP",
            Subtitle: "Blocks cloud keys, GitHub/Stripe tokens, database connection strings, and PEM private keys.",
            ComplianceTags: "SOC2 · ISO 27001",
            Rules:
            [
                new("ENG_AWS_ACCESS_KEY", "CRITICAL", @"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
                new("ENG_GITHUB_TOKEN", "CRITICAL", @"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
                new("ENG_STRIPE_SECRET", "CRITICAL", @"\b(?:sk|rk)_live_[A-Za-z0-9]{24,99}\b"),
                new("ENG_DB_CONN_URI", "HIGH", @"\b(?:postgres|postgresql|mysql|mongodb\+srv|redis)://[^/\s:@]+:[^/\s@]+@[^\s]+"),
                new("ENG_PEM_PRIVATE_KEY", "CRITICAL", @"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"),
            ]),
        new EnterpriseDlpPack(
            Id: "finance-pci",
            Title: "Finance & PCI-DSS",
            Subtitle: "Detects SWIFT/BIC codes, brokerage/exchange API secrets, tax IDs, and IBAN/card markers.",
            ComplianceTags: "PCI-DSS · SOX · GDPR",
            Rules:
            [
                new("FIN_IBAN_CANDIDATE", "HIGH", @"\b[A-Z]{2}[0-9]{2}(?:[A-Z0-9]{11,30}|(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,4})?)\b"),
                new("FIN_SWIFT_BIC", "MEDIUM", @"(?i)\b(?:swift|bic)[#:\s-]{1,4}[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b"),
                new("FIN_ROUTING_ACCOUNT", "HIGH", @"\b(?:routing|aba)[_\s:-]{1,3}[0-9]{9}\b"),
                new("FIN_EXCHANGE_KEY", "CRITICAL", @"\b(?:binance|coinbase|kraken|okx)_(?:api|secret)_[A-Za-z0-9]{20,64}\b"),
            ]),
        new EnterpriseDlpPack(
            Id: "healthcare-hipaa",
            Title: "Healthcare & HIPAA",
            Subtitle: "Guards patient medical record numbers (MRN), NPI identifiers, and US SSN patterns.",
            ComplianceTags: "HIPAA · HITECH",
            Rules:
            [
                new("HIPAA_US_SSN", "CRITICAL", @"\b[0-9]{3}[ .\u2013\u2014-][0-9]{2}[ .\u2013\u2014-][0-9]{4}\b"),
                new("HIPAA_MRN_TAG", "HIGH", @"(?i)\b(?:MRN|PATIENT_ID|MED_REC)[#:\s-]{1,3}[A-Z0-9]{6,16}\b"),
                new("HIPAA_NPI_TAG", "MEDIUM", @"(?i)\bNPI[#:\s-]{1,3}[0-9]{10}\b"),
                new("HIPAA_ICD10_PATIENT", "MEDIUM", @"(?i)\b(?:diagnosis|icd10)[#:\s-]{1,3}[A-TV-Z][0-9]{2}\.[0-9A-Z]{1,4}\b"),
            ]),
        new EnterpriseDlpPack(
            Id: "web3-treasury",
            Title: "Web3 & Treasury Shield",
            Subtitle: "Stops raw EVM/Solana private keys, BIP-39 mnemonic headers, and multisig signer dumps.",
            ComplianceTags: "Web3 · Non-Custodial",
            Rules:
            [
                new("WEB3_EVM_PRIVKEY_LABEL", "CRITICAL", @"(?i)\b(?:private_key|privatekey|privkey|wallet_key|walletkey)[""'\s:=]{1,8}0x[0-9a-f]{64}\b"),
                new("WEB3_WIF_PRIVKEY", "CRITICAL", @"\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b"),
                new("WEB3_MNEMONIC_LABEL", "CRITICAL", @"(?i)\b(?:seed_phrase|seedphrase|mnemonic|recovery_phrase|recoveryphrase)[""'\s:=]{1,8}[a-z]{3,12}(?:\s+[a-z]{3,12}){11,23}\b"),
                new("WEB3_SAFE_OWNER_SECRET", "HIGH", @"(?i)\b(?:gnosis|safe)_signer_key[""'\s:=]{1,8}[A-Za-z0-9+/=_-]{32,128}\b"),
            ]),
    ];

    public static string DefaultDlpRulesPath()
    {
        if (OperatingSystem.IsWindows())
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "LockTier",
                "dlp-rules.json");
        }

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return Path.Combine(home, ".config", "locktier", "dlp-rules.json");
    }

    public static string BuildRulesJson(IEnumerable<string> selectedPackIds)
    {
        var idSet = new HashSet<string>(
            selectedPackIds.Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()),
            StringComparer.OrdinalIgnoreCase);

        var rules = new List<object>();
        foreach (var pack in All)
        {
            if (!idSet.Contains(pack.Id))
            {
                continue;
            }

            foreach (var rule in pack.Rules)
            {
                // Compile check with NonBacktracking guarantees zero ReDoS on every exported rule.
                _ = new Regex(rule.Pattern, RegexOptions.NonBacktracking | RegexOptions.CultureInvariant);
                rules.Add(new
                {
                    name = rule.Name,
                    severity = rule.Severity,
                    pattern = rule.Pattern,
                    pack = pack.Id,
                });
            }
        }

        var doc = new
        {
            schema = "locktier.dlp.rules.v1",
            packs = All.Where(p => idSet.Contains(p.Id)).Select(p => p.Id).ToArray(),
            rules,
        };
        return JsonSerializer.Serialize(doc, IndentedJson);
    }

    public static (bool Saved, string PathOrError, int RuleCount) SaveSelectedPacks(
        IEnumerable<string> selectedPackIds,
        string? outputPath = null)
    {
        var target = string.IsNullOrWhiteSpace(outputPath) ? DefaultDlpRulesPath() : Path.GetFullPath(outputPath);
        string? tmp = null;
        try
        {
            var dir = Path.GetDirectoryName(target);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                if (StorageSafety.IsReparsePointInPath(dir))
                {
                    return (false, "Refused to write dlp-rules.json into a symlinked directory.", 0);
                }

                Directory.CreateDirectory(dir);
                if (StorageSafety.IsReparsePointInPath(dir))
                {
                    return (false, "Refused to write dlp-rules.json into a symlinked directory.", 0);
                }
            }

            if (StorageSafety.IsReparsePointInPath(target))
            {
                return (false, "Refused to overwrite symlinked dlp-rules.json path.", 0);
            }

            var idList = selectedPackIds.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var json = BuildRulesJson(idList);
            tmp = $"{target}.{Guid.NewGuid():N}.tmp";
            File.WriteAllText(tmp, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            if (StorageSafety.IsReparsePointInPath(target))
            {
                return (false, "Refused to overwrite symlinked dlp-rules.json path.", 0);
            }

            File.Move(tmp, target, overwrite: true);
            tmp = null;

            var count = All.Where(p => idList.Contains(p.Id, StringComparer.OrdinalIgnoreCase)).Sum(p => p.Rules.Count);
            return (true, target, count);
        }
        catch (Exception ex)
        {
            return (false, ex.Message, 0);
        }
        finally
        {
            if (tmp is not null)
            {
                try
                {
                    if (File.Exists(tmp))
                    {
                        File.Delete(tmp);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
    }

    public static IReadOnlyList<string> LoadSelectedPackIds(string? path = null)
    {
        var target = string.IsNullOrWhiteSpace(path) ? DefaultDlpRulesPath() : path;
        try
        {
            if (!File.Exists(target) || StorageSafety.IsReparsePointInPath(target))
            {
                return Array.Empty<string>();
            }

            using var doc = JsonDocument.Parse(File.ReadAllText(target));
            if (doc.RootElement.TryGetProperty("packs", out var packsProp) && packsProp.ValueKind == JsonValueKind.Array)
            {
                return packsProp.EnumerateArray()
                    .Where(e => e.ValueKind == JsonValueKind.String)
                    .Select(e => e.GetString() ?? string.Empty)
                    .Where(s => !string.IsNullOrWhiteSpace(s))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToArray();
            }
        }
        catch
        {
        }

        return Array.Empty<string>();
    }
}
