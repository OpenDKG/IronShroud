// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Contracts;

namespace LockTier.Presentation;

/// <summary>Small, shared legacy checks used only to remove or replace pre-rename LockTier hooks.</summary>
public static class LegacyHookIdentity
{
    public const string DataDirectoryName = LegacyIdentity.DataDirectoryName;

    public static string ScriptName(string locktierName) => LegacyIdentity.ScriptName(locktierName);

    private static readonly string[] LegacyDataDirectories =
    [
        LegacyIdentity.DataDirectoryName,
        "Axiom",
        "IronShroud",
    ];

    private static readonly string[] LegacyScriptPrefixes =
    [
        "netpetra-",
        "axiom-",
        "ironshroud-",
    ];

    public static IReadOnlyList<string> LegacyScriptNames(string locktierName) =>
        LegacyScriptPrefixes
            .Select(prefix => locktierName.Replace("locktier-", prefix, StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

    public static IReadOnlyList<string> AllLegacyDataDirectories => LegacyDataDirectories;

    public static bool IsLegacyCommand(string? command) =>
        !string.IsNullOrWhiteSpace(command) &&
        (command.Contains("netpetra-", StringComparison.OrdinalIgnoreCase) ||
         command.Contains("ironshroud-", StringComparison.OrdinalIgnoreCase) ||
         command.Contains("axiom-codex-hook", StringComparison.OrdinalIgnoreCase) ||
         command.Contains("axiom-claude-hook", StringComparison.OrdinalIgnoreCase) ||
         command.Contains("axiom-cursor-hook", StringComparison.OrdinalIgnoreCase) ||
         command.Contains("axiom-windsurf-hook", StringComparison.OrdinalIgnoreCase) ||
         command.Contains("axiom-copilot-hook", StringComparison.OrdinalIgnoreCase) ||
         command.Contains("axiom-gemini-hook", StringComparison.OrdinalIgnoreCase) ||
         command.Contains("axiom-guard-bridge", StringComparison.OrdinalIgnoreCase) ||
         command.Contains("axiom-blackbox", StringComparison.OrdinalIgnoreCase) ||
         command.Contains("\\" + LegacyIdentity.DataDirectoryName + "\\", StringComparison.OrdinalIgnoreCase) ||
         command.Contains("/" + LegacyIdentity.DataDirectoryName + "/", StringComparison.OrdinalIgnoreCase) ||
         command.Contains("\\Axiom\\modules\\", StringComparison.OrdinalIgnoreCase) ||
         command.Contains("/Axiom/modules/", StringComparison.OrdinalIgnoreCase) ||
         command.Contains("\\IronShroud\\", StringComparison.OrdinalIgnoreCase) ||
         command.Contains("/IronShroud/", StringComparison.OrdinalIgnoreCase) ||
         command.Contains(LegacyIdentity.CopilotHookFileName, StringComparison.OrdinalIgnoreCase) ||
         command.Contains("ironshroud.json", StringComparison.OrdinalIgnoreCase));

    public static bool IsLegacyManagedText(string? text) =>
        text is not null &&
        (text.Contains(LegacyIdentity.HookMarker, StringComparison.Ordinal) ||
         text.Contains("Managed by Axiom", StringComparison.Ordinal) ||
         text.Contains("Managed by IronShroud", StringComparison.Ordinal));
}
