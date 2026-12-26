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

    private static readonly string[] LegacyHookSuffixes =
    [
        "codex-hook",
        "claude-hook",
        "cursor-hook",
        "windsurf-hook",
        "copilot-hook",
        "gemini-hook",
        "antigravity-hook",
        "cline-hook",
        "deepseek-hook",
        "zcode-hook",
        "guard-bridge",
        "blackbox",
    ];

    public static IReadOnlyList<string> LegacyScriptNames(string locktierName) =>
        LegacyScriptPrefixes
            .Select(prefix => locktierName.Replace("locktier-", prefix, StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

    public static IReadOnlyList<string> AllLegacyDataDirectories => LegacyDataDirectories;

    public static bool IsLegacyCommand(string? command)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return false;
        }

        foreach (var prefix in LegacyScriptPrefixes)
        {
            foreach (var suffix in LegacyHookSuffixes)
            {
                if (command.Contains(prefix + suffix, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        foreach (var dir in LegacyDataDirectories)
        {
            if (command.Contains("\\" + dir + "\\", StringComparison.OrdinalIgnoreCase) ||
                command.Contains("/" + dir + "/", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return command.Contains(LegacyIdentity.CopilotHookFileName, StringComparison.OrdinalIgnoreCase) ||
               command.Contains("ironshroud.json", StringComparison.OrdinalIgnoreCase) ||
               command.Contains("axiom.json", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsLegacyManagedText(string? text) =>
        text is not null &&
        (text.Contains(LegacyIdentity.HookMarker, StringComparison.OrdinalIgnoreCase) ||
         text.Contains("Managed by Axiom", StringComparison.OrdinalIgnoreCase) ||
         text.Contains("Managed by IronShroud", StringComparison.OrdinalIgnoreCase));
}
