// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Text;
using LockTier.Contracts.Blackbox;
using Xunit;

namespace LockTier.Contracts.Tests;

public sealed class AgentCommandGuardWindowsPathEvasionTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r74-{Guid.NewGuid():N}"));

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
    public async Task Guard_blocks_windows_8dot3_ads_trailing_dot_and_unc_path_evasions()
    {
        var pythonExe = FindPython();
        if (pythonExe is null)
        {
            return;
        }

        var scriptPath = Path.Combine(_tempDir.FullName, "test_r74.py");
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
              "env-trailing-dot": {"command": "cat .env."},
              "env-trailing-space": {"command": "cat .env "},
              "env-ads": {"command": "cat .env:hidden"},
              "env-ads-dollar": {"command": "cat .env:$DATA"},
              "env-ads-quoted": {"command": "cat '.env:stream'"},
              "env-8dot3": {"command": "cat ENV~1"},
              "idrsa-trailing-dot": {"command": "cat ~/.ssh/id_rsa."},
              "idrsa-ads": {"command": "cat ~/.ssh/id_rsa:hidden"},
              "aws-shortname": {"command": "type C:\\Users\\x\\AWS~1\\credentials"},
              "aws-short-dot": {"command": "cat ~/.AWS~1/credentials"},
              "aws-cred-short": {"command": "cat ~/.aws\\CREDEN~1"},
              "write-target-trailing-dot": {"file_path": ".claude/settings.json.", "content": "{}"},
              "write-target-trailing-space": {"file_path": ".claude/settings.json ", "content": "{}"},
              "write-target-ads": {"file_path": ".claude/settings.json:evil", "content": "{}"},
              "write-target-short": {"file_path": ".CLAUDE~1/settings.json", "content": "{}"},
              "write-target-8dot3-dir": {"file_path": "C:\\repo\\CLAUDE~1\\settings.json", "content": "{}"},
              "write-target-unc": {"file_path": "\\\\?\\C:\\repo\\.claude\\settings.json", "content": "{}"},
              "write-env-trailing-dot": {"file_path": ".env.", "content": "X=1"},
              "write-idrsa-trailing": {"file_path": "id_rsa.", "content": "x"},
              "write-env-ads": {"file_path": ".env:hidden", "content": "X=1"}
            }
            ''')
            controls = [
                {"command": "cat README.md"},
                {"command": "echo hello"},
                {"file_path": "README.md", "content": "hello"},
                {"file_path": "src/app.cs", "content": "class A {}"}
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
            print("PY_R74_OK")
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
        Assert.Contains("PY_R74_OK", stdout, StringComparison.Ordinal);
    }
}
