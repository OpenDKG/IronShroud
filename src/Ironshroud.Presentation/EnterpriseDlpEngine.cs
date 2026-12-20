// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net.Http;
using System.Text.RegularExpressions;
using Ironshroud.Core;

namespace Ironshroud.Presentation;

public sealed record CustomDlpRule(
    string Name,
    string Severity,
    Regex Pattern);

public sealed record EnterpriseDlpScanResult(
    string ProcessedText,
    int RedactedCount,
    IReadOnlyList<string> Findings);

/// <summary>
/// Community Edition stub for Enterprise 2-Way PII DLP, custom org regex rules, and SIEM export.
/// Official IronShroud release builds include the commercial implementation.
/// </summary>
public static class EnterpriseDlpEngine
{
    public const int MaxCustomRules = 64;

    public static long SiemDroppedEvents => 0;

    public static bool PassesLuhnCheck(string candidate) => false;

    public static bool PassesIbanMod97Check(string candidate) => false;

    public static IReadOnlyList<CustomDlpRule> LoadCustomRulesFromFile(string filePath) =>
        Array.Empty<CustomDlpRule>();

    public static IReadOnlyList<CustomDlpRule> LoadCustomRulesFromFile(string filePath, out string? error)
    {
        error = null;
        return Array.Empty<CustomDlpRule>();
    }

    public static IReadOnlyList<CustomDlpRule> ParseCustomRulesJson(string json) =>
        Array.Empty<CustomDlpRule>();

    public static IReadOnlyList<CustomDlpRule> ParseCustomRulesJson(string json, out string? error)
    {
        error = null;
        return Array.Empty<CustomDlpRule>();
    }

    public static EnterpriseDlpScanResult Inspect(
        string text,
        bool enablePiiDlp,
        IReadOnlyList<CustomDlpRule>? customRules,
        bool redact) =>
        new(text ?? string.Empty, 0, Array.Empty<string>());

    public static Task TryEmitSiemEventAsync(
        HttpClient http,
        Uri webhookUri,
        IronshroudLicenseInfo license,
        string direction,
        string action,
        string path,
        int secretsRedacted,
        IReadOnlyList<string> findings) =>
        Task.CompletedTask;
}
