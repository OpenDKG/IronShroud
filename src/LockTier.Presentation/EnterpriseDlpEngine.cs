// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;
using LockTier.Core;

namespace LockTier.Presentation;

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
/// Official LockTier release builds include the commercial implementation.
/// </summary>
public static class EnterpriseDlpEngine
{
    public const int MaxCustomRules = 64;

    private const long MaxCustomRulesFileBytes = 1024 * 1024;

    private static readonly TimeSpan CustomRuleTimeout = TimeSpan.FromMilliseconds(250);

    public static long SiemDroppedEvents => 0;

    public static bool PassesLuhnCheck(string candidate) => false;

    public static bool PassesIbanMod97Check(string candidate) => false;

    public static IReadOnlyList<CustomDlpRule> LoadCustomRulesFromFile(string filePath)
    {
        var rules = LoadCustomRulesFromFile(filePath, out var error);
        if (!string.IsNullOrWhiteSpace(error))
        {
            throw new InvalidDataException(error);
        }

        return rules;
    }

    public static IReadOnlyList<CustomDlpRule> LoadCustomRulesFromFile(string filePath, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(filePath))
        {
            error = "Custom DLP rules file path is empty.";
            return Array.Empty<CustomDlpRule>();
        }

        try
        {
            var info = new FileInfo(filePath);
            if (!info.Exists)
            {
                error = $"Custom DLP rules file was not found: {filePath}";
                return Array.Empty<CustomDlpRule>();
            }

            if (info.Length > MaxCustomRulesFileBytes)
            {
                error = $"Custom DLP rules file exceeds the {MaxCustomRulesFileBytes} byte limit.";
                return Array.Empty<CustomDlpRule>();
            }

            return ParseCustomRulesJson(File.ReadAllText(filePath), out error);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            error = $"Could not read custom DLP rules file: {exception.Message}";
            return Array.Empty<CustomDlpRule>();
        }
    }

    public static IReadOnlyList<CustomDlpRule> ParseCustomRulesJson(string json)
    {
        var rules = ParseCustomRulesJson(json, out var error);
        if (!string.IsNullOrWhiteSpace(error))
        {
            throw new InvalidDataException(error);
        }

        return rules;
    }

    public static IReadOnlyList<CustomDlpRule> ParseCustomRulesJson(string json, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(json))
        {
            error = "Custom DLP rules JSON is empty.";
            return Array.Empty<CustomDlpRule>();
        }

        try
        {
            using var document = JsonDocument.Parse(json);
            JsonElement array;
            if (document.RootElement.ValueKind == JsonValueKind.Array)
            {
                array = document.RootElement;
            }
            else if (document.RootElement.ValueKind == JsonValueKind.Object &&
                     document.RootElement.TryGetProperty("rules", out var rulesElement) &&
                     rulesElement.ValueKind == JsonValueKind.Array)
            {
                array = rulesElement;
            }
            else
            {
                error = "Custom DLP rules JSON must be an array or an object with a 'rules' array.";
                return Array.Empty<CustomDlpRule>();
            }

            if (array.GetArrayLength() == 0)
            {
                return Array.Empty<CustomDlpRule>();
            }

            if (array.GetArrayLength() > MaxCustomRules)
            {
                error = $"Custom DLP rules JSON contains {array.GetArrayLength()} rules; the maximum is {MaxCustomRules}.";
                return Array.Empty<CustomDlpRule>();
            }

            var rules = new List<CustomDlpRule>();
            foreach (var item in array.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object)
                {
                    error = "Each custom DLP rule must be a JSON object.";
                    return Array.Empty<CustomDlpRule>();
                }

                var name = ReadString(item, "name") ?? ReadString(item, "Name");
                var pattern = ReadString(item, "pattern") ?? ReadString(item, "Pattern") ??
                              ReadString(item, "regex") ?? ReadString(item, "Regex");
                var severity = ReadString(item, "severity") ?? ReadString(item, "Severity") ?? "high";
                if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(pattern))
                {
                    error = "Each custom DLP rule requires non-empty 'name' and 'pattern' fields.";
                    return Array.Empty<CustomDlpRule>();
                }

                name = name.Trim();
                severity = severity.Trim().ToLowerInvariant();
                if (name.Length > 128 || name.Any(char.IsControl))
                {
                    error = "Custom DLP rule names must be at most 128 characters without control characters.";
                    return Array.Empty<CustomDlpRule>();
                }

                if (severity is not ("low" or "medium" or "high" or "critical"))
                {
                    error = $"Custom DLP rule '{name}' has unsupported severity '{severity}'.";
                    return Array.Empty<CustomDlpRule>();
                }

                try
                {
                    Regex regex;
                    try
                    {
                        regex = new Regex(
                            pattern,
                            RegexOptions.CultureInvariant | RegexOptions.NonBacktracking,
                            CustomRuleTimeout);
                    }
                    catch (NotSupportedException)
                    {
                        regex = new Regex(
                            pattern,
                            RegexOptions.Compiled | RegexOptions.CultureInvariant,
                            CustomRuleTimeout);
                    }
                    rules.Add(new CustomDlpRule(name, severity, regex));
                }
                catch (Exception exception) when (exception is ArgumentException or NotSupportedException)
                {
                    error = $"Custom DLP rule '{name}' has an invalid or unsupported regex: {exception.Message}";
                    return Array.Empty<CustomDlpRule>();
                }
            }

            return rules;
        }
        catch (JsonException exception)
        {
            error = $"Malformed custom DLP rules JSON: {exception.Message}";
            return Array.Empty<CustomDlpRule>();
        }
    }

    private static string? ReadString(JsonElement element, string propertyName) =>
        element.TryGetProperty(propertyName, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    public static EnterpriseDlpScanResult Inspect(
        string text,
        bool enablePiiDlp,
        IReadOnlyList<CustomDlpRule>? customRules,
        bool redact) =>
        new(text ?? string.Empty, 0, Array.Empty<string>());

    public static Task TryEmitSiemEventAsync(
        HttpClient http,
        Uri webhookUri,
        LockTierLicenseInfo license,
        string direction,
        string action,
        string path,
        int secretsRedacted,
        IReadOnlyList<string> findings) =>
        Task.CompletedTask;
}
