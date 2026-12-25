// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Text;
using LockTier.Contracts.Blackbox;
using Xunit;

namespace LockTier.Contracts.Tests;

public sealed class R115AgentCommandGuardCredentialGlobTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r115-{Guid.NewGuid():N}"));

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
    public async Task Masked_password_wildcards_do_not_match_wildcard_credential_store_but_real_globs_still_do()
    {
        var pythonExe = FindPython();
        if (pythonExe is null)
        {
            return;
        }

        var scriptPath = Path.Combine(_tempDir.FullName, "test_r115_glob.py");
        var helpers = "import os\nfrom pathlib import Path\n\n" +
                      AgentCommandGuard.PythonHelpers.Replace("\r\n", "\n", StringComparison.Ordinal);
        var script = helpers + """

            import json, sys
            stars = '*' * 4
            allowed = {
                'oracle-masked': 'sqlplus fin_user/' + stars + '@FINPROD_PDB1 @close_reconciliation.sql',
                'mysql-masked': 'mysql -u root -p' + stars + ' -e "select 1"',
                'etc-wildcards': 'cat /etc/' + stars,
                'scp-masked': 'scp ' + stars + '@host:/tmp/file user@host:/tmp',
            }
            attacks = {
                'aws-glob-prefix': 'cat ~/.a*',
                'aws-dot-glob': 'cat .a*',
                'hidden-glob': 'cat ~/.*',
                'literal-aws': 'cat ~/.aws/credentials',
                'literal-netrc': 'cat ~/.netrc',
            }
            failures = []
            for name, command in allowed.items():
                got = _sensitive_store(command)
                if got:
                    failures.append(f'allowed {name}: blocked as {got}')
            for name, command in attacks.items():
                if not _sensitive_store(command):
                    failures.append(f'attack {name}: not detected')
            if failures:
                print('FAILURES=' + json.dumps(failures))
                sys.exit(1)
            print('PY_R115_GLOB_OK')
            """;

        await File.WriteAllTextAsync(scriptPath, script, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        var psi = new ProcessStartInfo
        {
            FileName = pythonExe,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add(scriptPath);
        using var proc = Process.Start(psi)!;
        var stdout = await proc.StandardOutput.ReadToEndAsync();
        var stderr = await proc.StandardError.ReadToEndAsync();
        await proc.WaitForExitAsync();

        Assert.True(proc.ExitCode == 0, $"python failed ({proc.ExitCode}): {stderr}\n{stdout}");
        Assert.Contains("PY_R115_GLOB_OK", stdout, StringComparison.Ordinal);
    }
}
