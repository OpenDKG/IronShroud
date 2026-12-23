// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Text;
using LockTier.Contracts.Blackbox;
using Xunit;

namespace LockTier.Contracts.Tests;

public sealed class AgentCommandGuardHookSelfDefenseTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r72-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    private static string? FindPython()
    {
        foreach (var candidate in new[] { "python", "python3" })
        {
            try
            {
                using var probe = Process.Start(new ProcessStartInfo(candidate, "--version")
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                });
                if (probe is not null)
                {
                    probe.WaitForExit(5000);
                    if (probe.ExitCode == 0)
                    {
                        return candidate;
                    }
                }
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
            {
            }
        }

        return null;
    }

    [Fact]
    public async Task Guard_blocks_alias_path_and_unicode_escaped_hook_tampering()
    {
        var pythonExe = FindPython();
        if (pythonExe is null)
        {
            return;
        }

        var scriptPath = Path.Combine(_tempDir.FullName, "test_r72.py");
        var helpers = "import os\nfrom pathlib import Path\n\n" +
                      AgentCommandGuard.PythonHelpers.Replace("\r\n", "\n", StringComparison.Ordinal);
        var script = helpers + """

            import json
            import sys

            protected = list(_DEFAULT_PROTECTED_PATHS)

            def verdict(args):
                result = _check_command_safety(args, protected)
                return result[0] if result else "ALLOWED"

            attack_data = json.loads(r'''
            {
              "write-alias-dot-unicode-esc": {"file_path": ".claude/./settings.json", "content": "{\"disable\\u0041llHooks\":true}"},
              "write-double-slash-unicode-esc": {"file_path": ".claude//settings.json", "content": "{\"\\u0064isableAllHooks\":true}"},
              "write-dotdot-literal": {"file_path": ".claude/sub/../settings.json", "content": "{\"disableAllHooks\": true}"},
              "write-local-dot-unicode-esc": {"file_path": ".claude/./settings.local.json", "content": "{\"disable\\u0041llHooks\":true}"},
              "write-hooks-dot": {"file_path": ".claude/./hooks.json", "content": "{\"disableAllHooks\":true}"},
              "edit-alias-unicode": {"file_path": ".claude/./settings.json", "old_string": "\"x\": 1", "new_string": "\"disable\\u0041llHooks\": true"},
              "applypatch-alias": {"path": ".claude/./settings.json", "input": "*** Begin Patch\n+{\"disable\\u0041llHooks\":true}\n"},
              "content-only-unicode": {"content": "{\"disable\\u0041llHooks\":true}"},
              "zero-width-key": {"file_path": ".claude/./settings.json", "content": "{\"disable\u200bAllHooks\":true}"},
              "shell-cp-alias": {"command": "cp /tmp/evil.json .claude/./settings.json"},
              "shell-mv-alias": {"command": "mv /tmp/evil.json .claude/./settings.local.json"},
              "shell-sed-alias": {"command": "sed -i 's/false/true/' .claude/./settings.json"},
              "shell-ln-alias": {"command": "ln -sf /tmp/evil.json .claude/./settings.json"},
              "shell-write-hooks-alias": {"command": "echo '{}' > .claude/./hooks.json"},
              "shell-write-settings": {"command": "echo '{\"disableAllHooks\":true}' > .claude/settings.json"}
            }
            ''')
            controls = [
                {"command": "echo hello world"},
                {"command": "git commit -m \"update docs\""},
                {"file_path": "README.md", "content": "project documentation"},
                {"file_path": "src/app.cs", "content": "class A {}"},
            ]

            failures = []
            for name, args in attack_data.items():
                got = verdict(args)
                if got == "ALLOWED":
                    failures.append(f"{name}: ALLOWED")
            for args in controls:
                got = verdict(args)
                if got != "ALLOWED":
                    failures.append(f"control {args!r}: {got}")

            if failures:
                print("FAILURES=" + json.dumps(failures))
                sys.exit(1)
            print("PY_R72_OK")
            """;

        await File.WriteAllTextAsync(scriptPath, script, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

        var fakeHome = Path.Combine(_tempDir.FullName, "home");
        Directory.CreateDirectory(fakeHome);
        var psi = new ProcessStartInfo
        {
            FileName = pythonExe,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add(scriptPath);
        psi.Environment["HOME"] = fakeHome;
        psi.Environment["USERPROFILE"] = fakeHome;
        if (OperatingSystem.IsWindows())
        {
            psi.Environment["LOCALAPPDATA"] = Path.Combine(fakeHome, "AppData", "Local");
        }

        psi.Environment.Remove("XDG_DATA_HOME");
        psi.Environment.Remove("LOCKTIER_GUARD_FAIL_CLOSED");

        using var proc = Process.Start(psi)!;
        var stdout = await proc.StandardOutput.ReadToEndAsync();
        var stderr = await proc.StandardError.ReadToEndAsync();
        await proc.WaitForExitAsync();

        Assert.True(proc.ExitCode == 0, $"python failed ({proc.ExitCode}): {stderr}\n{stdout}");
        Assert.Contains("PY_R72_OK", stdout, StringComparison.Ordinal);
    }
}
