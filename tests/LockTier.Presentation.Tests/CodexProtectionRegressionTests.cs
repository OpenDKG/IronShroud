// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.IO;
using System.Linq;
using System.Text.Json.Nodes;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class CodexProtectionRegressionTests
{
    private static readonly string[] ExpectedEvents =
    [
        "SessionStart",
        "UserPromptSubmit",
        "PreToolUse",
        "PostToolUse",
        "Stop",
    ];

    [Fact]
    public void EnsureInstalled_writes_powershell_call_operator_in_commandWindows_for_all_five_hooks()
    {
        var tempRoot = CreateTempDirectory();
        try
        {
            var (userProfile, localAppData, pythonPath) = PrepareCodexEnvironment(tempRoot);
            var protection = new CodexProtection(userProfile, localAppData);

            Assert.True(protection.EnsureInstalled());
            Assert.True(protection.IsInstalled);

            var root = JsonNode.Parse(File.ReadAllText(protection.HooksPath)) as JsonObject;
            Assert.NotNull(root);
            var hooks = root!["hooks"] as JsonObject;
            Assert.NotNull(hooks);

            var expectedCommand = $"\"{pythonPath}\" \"{protection.HookScriptPath}\" --bridge-version {AgentHookScript.Version}";
            var expectedCommandWindows = $"& {expectedCommand}";

            foreach (var eventName in ExpectedEvents)
            {
                var groups = hooks![eventName] as JsonArray;
                Assert.NotNull(groups);
                var handlers = groups!.OfType<JsonObject>()
                    .SelectMany(g => (g["hooks"] as JsonArray)?.OfType<JsonObject>() ?? Enumerable.Empty<JsonObject>())
                    .ToList();

                var handler = Assert.Single(handlers);
                Assert.Equal(expectedCommand, handler["command"]?.GetValue<string>());
                Assert.Equal(expectedCommandWindows, handler["commandWindows"]?.GetValue<string>());
            }
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void EnsureInstalled_upgrades_legacy_missing_ampersand_and_removes_axiom_ironshroud_hooks_while_preserving_user_hooks()
    {
        var tempRoot = CreateTempDirectory();
        try
        {
            var (userProfile, localAppData, pythonPath) = PrepareCodexEnvironment(tempRoot);
            var protection = new CodexProtection(userProfile, localAppData);
            var oldBrokenCommand = $"\"{pythonPath}\" \"{protection.HookScriptPath}\" --bridge-version {AgentHookScript.Version}";

            var seed = new JsonObject
            {
                ["hooks"] = new JsonObject
                {
                    ["PreToolUse"] = new JsonArray(
                        new JsonObject
                        {
                            ["matcher"] = "*",
                            ["hooks"] = new JsonArray(
                                new JsonObject
                                {
                                    ["type"] = "command",
                                    ["command"] = oldBrokenCommand,
                                    ["commandWindows"] = oldBrokenCommand,
                                    ["timeout"] = 30,
                                },
                                new JsonObject
                                {
                                    ["type"] = "command",
                                    ["command"] = "\"C:\\Python\\python.exe\" \"C:\\Users\\dev\\AppData\\Local\\Axiom\\modules\\blackbox\\agent-blackbox\\axiom-codex-hook.py\" --bridge-version 2",
                                    ["commandWindows"] = "\"C:\\Python\\python.exe\" \"C:\\Users\\dev\\AppData\\Local\\Axiom\\modules\\blackbox\\agent-blackbox\\axiom-codex-hook.py\" --bridge-version 2",
                                    ["timeout"] = 30,
                                },
                                new JsonObject
                                {
                                    ["type"] = "command",
                                    ["command"] = "\"C:\\Python\\python.exe\" \"C:\\Users\\dev\\AppData\\Local\\IronShroud\\modules\\blackbox\\agent-blackbox\\ironshroud-codex-hook.py\" --bridge-version 2",
                                    ["commandWindows"] = "\"C:\\Python\\python.exe\" \"C:\\Users\\dev\\AppData\\Local\\IronShroud\\modules\\blackbox\\agent-blackbox\\ironshroud-codex-hook.py\" --bridge-version 2",
                                    ["timeout"] = 30,
                                },
                                new JsonObject
                                {
                                    ["type"] = "command",
                                    ["command"] = "my-custom-user-hook --audit",
                                    ["commandWindows"] = "my-custom-user-hook --audit",
                                    ["timeout"] = 15,
                                })
                        })
                }
            };
            File.WriteAllText(protection.HooksPath, seed.ToJsonString());

            // Pre-seed should be recognized as NOT current (missing & and containing legacy hooks)
            Assert.False(protection.IsInstalled);

            // EnsureInstalled should repair commandWindows and remove Axiom/IronShroud entries
            Assert.True(protection.EnsureInstalled());
            Assert.True(protection.IsInstalled);

            var root = JsonNode.Parse(File.ReadAllText(protection.HooksPath)) as JsonObject;
            var preToolGroups = root!["hooks"]!["PreToolUse"] as JsonArray;
            var allPreToolHandlers = preToolGroups!.OfType<JsonObject>()
                .SelectMany(g => (g["hooks"] as JsonArray)?.OfType<JsonObject>() ?? Enumerable.Empty<JsonObject>())
                .ToList();

            Assert.Equal(2, allPreToolHandlers.Count);
            Assert.Contains(allPreToolHandlers, h => h["command"]?.GetValue<string>() == "my-custom-user-hook --audit");
            Assert.Contains(allPreToolHandlers, h => h["commandWindows"]?.GetValue<string>() == $"& {oldBrokenCommand}");
            Assert.DoesNotContain(allPreToolHandlers, h => (h["command"]?.GetValue<string>() ?? string.Empty).Contains("axiom-codex-hook", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(allPreToolHandlers, h => (h["command"]?.GetValue<string>() ?? string.Empty).Contains("ironshroud-codex-hook", StringComparison.OrdinalIgnoreCase));

            // Subsequent EnsureInstalled calls must preserve the repaired commandWindows verbatim
            var contentBefore = File.ReadAllText(protection.HooksPath);
            Assert.True(protection.EnsureInstalled());
            Assert.Equal(contentBefore, File.ReadAllText(protection.HooksPath));
        }
        finally
        {
            Directory.Delete(tempRoot, recursive: true);
        }
    }

    private static (string UserProfile, string LocalAppData, string PythonPath) PrepareCodexEnvironment(string tempRoot)
    {
        var userProfile = Path.Combine(tempRoot, "profile");
        var localAppData = Path.Combine(tempRoot, "local");
        Directory.CreateDirectory(Path.Combine(userProfile, ".codex"));

        var blackboxRoot = Path.Combine(localAppData, "LockTier", "modules", "blackbox", "agent-blackbox");
        var pythonPath = AgentPlatform.VenvPython(blackboxRoot);
        Directory.CreateDirectory(Path.GetDirectoryName(pythonPath)!);
        File.WriteAllText(pythonPath, string.Empty);

        return (userProfile, localAppData, pythonPath);
    }

    private static string CreateTempDirectory()
    {
        var path = Path.Combine(Path.GetTempPath(), "locktier-codex-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }
}
