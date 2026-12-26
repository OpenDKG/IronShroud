// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace LockTier.Presentation;

/// <summary>
/// Installs the LockTier lifecycle bridge in the user's <c>~/.claude/settings.json</c>. The user
/// settings file is merged, never replaced, and unrelated hooks/settings are preserved.
/// </summary>
public sealed class ClaudeProtection
{
    private const string ScriptStem = "locktier-claude-hook";

    private const string Marker = "locktier-claude-hook.py";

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

    public ClaudeProtection(string? userProfile = null, string? localAppData = null)
    {
        _userProfile = userProfile ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        _localAppData = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        _allowSystemPython = localAppData is null;
    }

    public string ConfigDirectory => Path.Combine(_userProfile, ".claude");

    public string SettingsPath => Path.Combine(ConfigDirectory, "settings.json");

    private string BlackboxAgentRoot => Path.Combine(
        _localAppData,
        "LockTier",
        "modules",
        "blackbox",
        "agent-blackbox");

    private ResolvedHookRuntime? HookRuntime => AgentPlatform.ResolveHookRuntime(BlackboxAgentRoot, _allowSystemPython);

    private string RuntimeExecutablePath => HookRuntime?.ExecutablePath ?? AgentPlatform.ResolveHookPython(BlackboxAgentRoot, _allowSystemPython);

    private HookRuntimeKind ActiveRuntimeKind => HookRuntime?.Kind ?? HookRuntimeKind.Python;

    public string HookScriptPath => Path.Combine(BlackboxAgentRoot, ScriptStem + AgentPlatform.ScriptExtension(ActiveRuntimeKind));

    public IReadOnlyList<string> AllAllowedHookPaths =>
        [SettingsPath, .. AgentPlatform.ManagedScriptVariants(BlackboxAgentRoot, ScriptStem)];

    public bool IsClaudeDetected =>
        Directory.Exists(ConfigDirectory) ||
        File.Exists(SettingsPath) ||
        AgentBinaryLocator.IsClaudeAvailable();

    public bool IsInstalled => HookRuntime is { } rt && File.Exists(rt.ExecutablePath) && File.Exists(HookScriptPath) && HasAllHookEntries();

    public bool EnsureInstalled()
    {
        var runtime = HookRuntime;
        if (!IsClaudeDetected || runtime is null || !File.Exists(runtime.ExecutablePath))
        {
            return false;
        }

        try
        {
            if (StorageSafety.IsReparsePointInPath(ConfigDirectory) ||
                StorageSafety.IsReparsePointInPath(SettingsPath) ||
                StorageSafety.IsReparsePointInPath(HookScriptPath))
            {
                return false;
            }

            DeleteLegacyScripts();
            AgentPlatform.DeleteInactiveScriptVariants(BlackboxAgentRoot, ScriptStem, HookScriptPath);
            var script = AgentNativeHookScript.Build(runtime.Kind, "claude", () => AgentHookScript.Build("claude"));
            Directory.CreateDirectory(BlackboxAgentRoot);
            if (!File.Exists(HookScriptPath) || File.ReadAllText(HookScriptPath) != script)
            {
                File.WriteAllText(
                    HookScriptPath,
                    script,
                    new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }

            return MergeHookEntries();
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    public void Remove()
    {
        try
        {
            if (StorageSafety.IsReparsePointInPath(HookScriptPath) ||
                StorageSafety.IsReparsePointInPath(SettingsPath))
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

            if (!File.Exists(SettingsPath))
            {
                return;
            }

            var root = JsonNode.Parse(File.ReadAllText(SettingsPath)) as JsonObject;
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
                return;
            }

            if (hooks.Count == 0)
            {
                root.Remove("hooks");
            }

            StorageSafety.BackupFile(SettingsPath);
            File.WriteAllText(
                SettingsPath,
                root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }),
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException)
        {
        }
    }

    private bool HasAllHookEntries()
    {
        try
        {
            if (!File.Exists(SettingsPath))
            {
                return false;
            }

            var root = JsonNode.Parse(File.ReadAllText(SettingsPath)) as JsonObject;
            if (root?["hooks"] is not JsonObject hooks)
            {
                return false;
            }

            return HookEvents.All(hook =>
                hooks[hook.Name] is JsonArray groups &&
                groups.OfType<JsonObject>().Any(group =>
                    group["hooks"] is JsonArray handlers &&
                    handlers.OfType<JsonObject>().Any(IsCurrentHandler)));
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException)
        {
            return false;
        }
    }

    private string[] ExpectedArgs =>
        AgentPlatform.BuildHookArgs(ActiveRuntimeKind, HookScriptPath, "--bridge-version", AgentHookScript.Version);

    private bool IsCurrentHandler(JsonObject handler)
    {
        if (handler["command"] is not JsonValue commandValue ||
            !commandValue.TryGetValue<string>(out var command) ||
            !string.Equals(command, RuntimeExecutablePath, StringComparison.OrdinalIgnoreCase) ||
            handler["timeout"] is not JsonValue timeoutValue ||
            !timeoutValue.TryGetValue<int>(out var timeout) ||
            timeout != 30 ||
            handler["args"] is not JsonArray args)
        {
            return false;
        }

        var expected = ExpectedArgs;
        if (args.Count != expected.Length)
        {
            return false;
        }

        for (var i = 0; i < expected.Length; i++)
        {
            if (args[i] is not JsonValue val ||
                !val.TryGetValue<string>(out var actual) ||
                !string.Equals(actual, expected[i], StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    private bool IsOwnedHandler(JsonObject handler)
    {
        if (handler["command"] is not JsonValue commandValue ||
            !commandValue.TryGetValue<string>(out var command))
        {
            return false;
        }

        if (LegacyHookIdentity.IsLegacyCommand(command))
        {
            return true;
        }

        if (handler["args"] is JsonArray args)
        {
            foreach (var node in args)
            {
                if (node is JsonValue argVal && argVal.TryGetValue<string>(out var argText))
                {
                    if (LegacyHookIdentity.IsLegacyCommand(argText) ||
                        AgentPlatform.ContainsManagedHookStem(argText, ScriptStem))
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private bool MergeHookEntries()
    {
        if (HasAllHookEntries())
        {
            return true;
        }

        JsonObject root;
        if (File.Exists(SettingsPath))
        {
            if (JsonNode.Parse(File.ReadAllText(SettingsPath)) is not JsonObject existing)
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

        var changed = false;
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
                        changed = true;
                    }
                }

                if (handlers.Count == 0)
                {
                    groups.RemoveAt(index);
                }
            }

            groups.Add(BuildGroup(matcher, status));
            changed = true;
        }

        if (!changed)
        {
            return HasAllHookEntries();
        }

        StorageSafety.BackupFile(SettingsPath);
        Directory.CreateDirectory(ConfigDirectory);
        File.WriteAllText(
            SettingsPath,
            root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }),
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        return HasAllHookEntries();
    }

    private void DeleteLegacyScripts()
    {
        var candidates = new List<string>();
        foreach (var legacyName in LegacyHookIdentity.LegacyScriptNames(Marker))
        {
            candidates.Add(Path.Combine(BlackboxAgentRoot, legacyName));
            foreach (var legacyDir in LegacyHookIdentity.AllLegacyDataDirectories)
            {
                candidates.Add(Path.Combine(
                    _localAppData,
                    legacyDir,
                    "modules",
                    "blackbox",
                    "agent-blackbox",
                    legacyName));
            }
        }

        foreach (var path in candidates)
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
        var argsArray = new JsonArray(ExpectedArgs.Select(a => (JsonNode?)JsonValue.Create(a)).ToArray());
        var handler = new JsonObject
        {
            ["type"] = "command",
            ["command"] = RuntimeExecutablePath,
            ["args"] = argsArray,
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
}
