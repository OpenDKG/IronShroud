// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace LockTier.Presentation;

/// <summary>
/// Installs the LockTier five-event lifecycle bridge in <c>~/.codex/hooks.json</c>. Existing hooks are
/// merged, never replaced. Codex still requires the user to trust the exact hook definitions; this
/// class reports that trust state but never grants it.
/// </summary>
public sealed class CodexProtection
{
    private const string ScriptStem = "locktier-codex-hook";

    private const string Marker = "locktier-codex-hook.py";

    private static readonly (string Name, bool Matcher, string? Status)[] HookEvents =
    [
        ("SessionStart", true, "Starting LockTier guard"),
        ("UserPromptSubmit", false, "Scanning prompt with LockTier"),
        ("PreToolUse", true, "Checking tool call with LockTier"),
        ("PostToolUse", true, null),
        ("Stop", false, null),
    ];

    private readonly string _userProfile;

    private readonly string _localAppData;

    private readonly bool _allowSystemPython;

    public CodexProtection(string? userProfile = null, string? localAppData = null)
    {
        _userProfile = userProfile ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        _localAppData = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        _allowSystemPython = localAppData is null;
    }

    public string ConfigDirectory => Path.Combine(_userProfile, ".codex");

    public string HooksPath => Path.Combine(ConfigDirectory, "hooks.json");

    public string ConfigPath => Path.Combine(ConfigDirectory, "config.toml");

    private string BlackboxAgentRoot => Path.Combine(
        _localAppData,
        "LockTier",
        "modules",
        "blackbox",
        "agent-blackbox");

    private ResolvedHookRuntime? HookRuntime => AgentPlatform.ResolveHookRuntime(BlackboxAgentRoot, _allowSystemPython);

    private HookRuntimeKind ActiveRuntimeKind => HookRuntime?.Kind ?? HookRuntimeKind.Python;

    public string HookScriptPath => Path.Combine(BlackboxAgentRoot, ScriptStem + AgentPlatform.ScriptExtension(ActiveRuntimeKind));

    public IReadOnlyList<string> AllAllowedHookPaths =>
        [HooksPath, .. AgentPlatform.ManagedScriptVariants(BlackboxAgentRoot, ScriptStem)];

    private string ManagedCommand => HookRuntime is { } rt
        ? AgentPlatform.BuildPosixCommandLine(rt, HookScriptPath, "--bridge-version", AgentHookScript.Version)
        : $"{QuotePosix(AgentPlatform.ResolveHookPython(BlackboxAgentRoot, _allowSystemPython))} {QuotePosix(HookScriptPath)} --bridge-version {AgentHookScript.Version}";

    private string BaseManagedCommand => HookRuntime is { } rt
        ? AgentPlatform.BuildPosixCommandLine(rt, HookScriptPath)
        : $"{QuotePosix(AgentPlatform.ResolveHookPython(BlackboxAgentRoot, _allowSystemPython))} {QuotePosix(HookScriptPath)}";

    private string ManagedCommandWindows => HookRuntime is { } rt
        ? AgentPlatform.BuildPowerShellCommandLine(rt, HookScriptPath, "--bridge-version", AgentHookScript.Version)
        : $"& {QuotePowerShell(AgentPlatform.ResolveHookPython(BlackboxAgentRoot, _allowSystemPython))} {QuotePowerShell(HookScriptPath)} --bridge-version {AgentHookScript.Version}";

    private string BaseManagedCommandWindows => HookRuntime is { } rt
        ? AgentPlatform.BuildPowerShellCommandLine(rt, HookScriptPath)
        : $"& {QuotePowerShell(AgentPlatform.ResolveHookPython(BlackboxAgentRoot, _allowSystemPython))} {QuotePowerShell(HookScriptPath)}";

    private static bool IsSafeDoubleQuoted(string value) =>
        value.IndexOfAny(['$', '`', '"', '\r', '\n', '\u2018', '\u2019', '\u201A', '\u201B', '\u201C', '\u201D', '\u201E', '\u201F']) < 0 &&
        !value.EndsWith('\\');

    private static string QuotePosix(string value)
    {
        if (IsSafeDoubleQuoted(value))
        {
            return "\"" + value + "\"";
        }

        return "'" + value.Replace("'", "'\\''", StringComparison.Ordinal) + "'";
    }

    private static string QuotePowerShell(string value)
    {
        if (IsSafeDoubleQuoted(value))
        {
            return "\"" + value + "\"";
        }

        var normalized = value
            .Replace('\u2018', '\'')
            .Replace('\u2019', '\'')
            .Replace('\u201A', '\'')
            .Replace('\u201B', '\'')
            .Replace('\u201C', '\'')
            .Replace('\u201D', '\'')
            .Replace('\u201E', '\'')
            .Replace('\u201F', '\'');
        return "'" + normalized.Replace("'", "''", StringComparison.Ordinal) + "'";
    }

    public bool IsCodexDetected =>
        Directory.Exists(ConfigDirectory) ||
        File.Exists(HooksPath) ||
        AgentBinaryLocator.IsCodexAvailable();

    public bool IsInstalled => HookRuntime is { } rt && File.Exists(rt.ExecutablePath) && File.Exists(HookScriptPath) && HasAllHookEntries();

    public CodexTrustState TrustState =>
        new CodexTrustInspector(HooksPath, ConfigPath, ManagedCommand, HookScriptPath).Inspect();

    public bool EnsureInstalled()
    {
        var runtime = HookRuntime;
        if (!IsCodexDetected || runtime is null || !File.Exists(runtime.ExecutablePath))
        {
            return false;
        }

        try
        {
            if (StorageSafety.IsReparsePointInPath(ConfigDirectory) ||
                StorageSafety.IsReparsePointInPath(HooksPath) ||
                StorageSafety.IsReparsePointInPath(HookScriptPath))
            {
                return false;
            }

            DeleteLegacyScripts();
            AgentPlatform.DeleteInactiveScriptVariants(BlackboxAgentRoot, ScriptStem, HookScriptPath);
            var script = AgentNativeHookScript.Build(runtime.Kind, "codex", () => AgentHookScript.Build("codex"));
            Directory.CreateDirectory(BlackboxAgentRoot);
            if (!File.Exists(HookScriptPath) || File.ReadAllText(HookScriptPath) != script)
            {
                File.WriteAllText(HookScriptPath, script, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }

            return MergeHookEntries();
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    public void Remove()
    {
        try
        {
            if (StorageSafety.IsReparsePointInPath(HookScriptPath) ||
                StorageSafety.IsReparsePointInPath(HooksPath))
            {
                return;
            }

            foreach (var variant in AgentPlatform.ManagedScriptVariants(BlackboxAgentRoot, ScriptStem))
            {
                if (File.Exists(variant) && !StorageSafety.IsReparsePointInPath(variant))
                {
                    File.Delete(variant);
                }
            }

            DeleteLegacyScripts();

            if (!File.Exists(HooksPath))
            {
                return;
            }

            var root = JsonNode.Parse(File.ReadAllText(HooksPath)) as JsonObject;
            if (root?["hooks"] is not JsonObject hooks)
            {
                return;
            }

            var removed = false;
            foreach (var (eventName, _, _) in HookEvents)
            {
                if (hooks[eventName] is not JsonArray groups)
                {
                    continue;
                }

                for (var index = groups.Count - 1; index >= 0; index--)
                {
                    if (groups[index] is not JsonObject group ||
                        group["hooks"] is not JsonArray handlers)
                    {
                        continue;
                    }

                    for (var handlerIndex = handlers.Count - 1; handlerIndex >= 0; handlerIndex--)
                    {
                        if (handlers[handlerIndex] is JsonObject handler && IsOwnedHandler(handler))
                        {
                            handlers.RemoveAt(handlerIndex);
                            removed = true;
                        }
                    }

                    if (handlers.Count == 0)
                    {
                        groups.RemoveAt(index);
                    }
                }

                if (groups.Count == 0)
                {
                    hooks.Remove(eventName);
                }
            }

            if (!removed)
            {
                // No LockTier-owned hook was present; leave the user's file byte-identical.
                return;
            }

            if (hooks.Count == 0)
            {
                root.Remove("hooks");
            }

            StorageSafety.BackupFile(HooksPath);
            File.WriteAllText(
                HooksPath,
                root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }),
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
        }
    }

    private bool HasAllHookEntries()
    {
        try
        {
            if (!File.Exists(HooksPath))
            {
                return false;
            }

            var root = JsonNode.Parse(File.ReadAllText(HooksPath)) as JsonObject;
            if (root?["hooks"] is not JsonObject hooks)
            {
                return false;
            }

            return HookEvents.All(hook =>
                hooks[hook.Name] is JsonArray groups &&
                groups.OfType<JsonObject>().Any(group =>
                    group["hooks"] is JsonArray handlers &&
                    handlers.OfType<JsonObject>().Any(IsCurrentHandler))) &&
                !HasLegacyHookEntries(hooks);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    private static bool HasLegacyHookEntries(JsonObject hooks) =>
        HookEvents.Any(hook =>
            hooks[hook.Name] is JsonArray groups &&
            groups.OfType<JsonObject>().Any(group =>
                group["hooks"] is JsonArray handlers &&
                handlers.OfType<JsonObject>().Any(handler =>
                    LegacyHookIdentity.IsLegacyCommand(ReadString(handler, "command")) ||
                    LegacyHookIdentity.IsLegacyCommand(ReadString(handler, "commandWindows")))));

    private bool IsOwnedHandler(JsonObject handler)
    {
        var command = ReadString(handler, "command");
        var commandWindows = ReadString(handler, "commandWindows");
        if (LegacyHookIdentity.IsLegacyCommand(command) ||
            LegacyHookIdentity.IsLegacyCommand(commandWindows) ||
            AgentPlatform.ContainsManagedHookStem(command, ScriptStem) ||
            AgentPlatform.ContainsManagedHookStem(commandWindows, ScriptStem))
        {
            return true;
        }

        return string.Equals(command, ManagedCommand, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(command, BaseManagedCommand, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(commandWindows, ManagedCommandWindows, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(commandWindows, BaseManagedCommandWindows, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(commandWindows, ManagedCommand, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(commandWindows, BaseManagedCommand, StringComparison.OrdinalIgnoreCase);
    }

    private bool IsCurrentHandler(JsonObject handler) =>
        IsOwnedHandler(handler) &&
        handler["timeout"] is JsonValue timeoutValue &&
        timeoutValue.TryGetValue<int>(out var timeout) &&
        timeout == 30 &&
        string.Equals(ReadString(handler, "command"), ManagedCommand, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(ReadString(handler, "commandWindows"), ManagedCommandWindows, StringComparison.OrdinalIgnoreCase);

    private bool MergeHookEntries()
    {
        if (HasAllHookEntries())
        {
            return true;
        }

        JsonObject root;
        if (File.Exists(HooksPath))
        {
            if (JsonNode.Parse(File.ReadAllText(HooksPath)) is not JsonObject existing)
            {
                return false;
            }

            root = existing;
        }
        else
        {
            root = new JsonObject();
        }

        if (root["hooks"] is not null && root["hooks"] is not JsonObject)
        {
            return false;
        }

        if (root["hooks"] is not JsonObject hooks)
        {
            hooks = new JsonObject();
            root["hooks"] = hooks;
        }

        foreach (var (eventName, matcher, status) in HookEvents)
        {
            if (hooks[eventName] is not null && hooks[eventName] is not JsonArray)
            {
                return false;
            }

            if (hooks[eventName] is not JsonArray groups)
            {
                groups = new JsonArray();
                hooks[eventName] = groups;
            }

            for (var index = groups.Count - 1; index >= 0; index--)
            {
                if (groups[index] is not JsonObject group ||
                    group["hooks"] is not JsonArray handlers)
                {
                    continue;
                }

                for (var handlerIndex = handlers.Count - 1; handlerIndex >= 0; handlerIndex--)
                {
                    if (handlers[handlerIndex] is JsonObject handler && IsOwnedHandler(handler))
                    {
                        handlers.RemoveAt(handlerIndex);
                    }
                }

                if (handlers.Count == 0)
                {
                    groups.RemoveAt(index);
                }
            }

            groups.Add(BuildGroup(matcher, status));
        }

        Directory.CreateDirectory(ConfigDirectory);
        StorageSafety.BackupFile(HooksPath);
        File.WriteAllText(
            HooksPath,
            root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }),
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        return HasAllHookEntries();
    }

    private void DeleteLegacyScripts()
    {
        var paths = new List<string>();
        foreach (var legacyScript in LegacyHookIdentity.LegacyScriptNames(Marker))
        {
            paths.Add(Path.Combine(BlackboxAgentRoot, legacyScript));
            foreach (var legacyDir in LegacyHookIdentity.AllLegacyDataDirectories)
            {
                paths.Add(Path.Combine(
                    _localAppData,
                    legacyDir,
                    "modules",
                    "blackbox",
                    "agent-blackbox",
                    legacyScript));
            }
        }

        foreach (var path in paths)
        {
            try
            {
                if (File.Exists(path) && !StorageSafety.IsReparsePointInPath(path))
                {
                    File.Delete(path);
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    private JsonObject BuildGroup(bool matcher, string? status)
    {
        var handler = new JsonObject
        {
            ["type"] = "command",
            ["command"] = ManagedCommand,
            ["commandWindows"] = ManagedCommandWindows,
            ["timeout"] = 30,
        };
        if (status is not null)
        {
            handler["statusMessage"] = status;
        }

        var group = new JsonObject
        {
            ["hooks"] = new JsonArray(handler),
        };
        if (matcher)
        {
            group["matcher"] = "*";
        }

        return group;
    }

    private static string? ReadString(JsonObject? node, string propertyName) =>
        node?[propertyName] is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;
}
