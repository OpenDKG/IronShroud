// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using Xunit;

namespace LockTier.Service.Hosting.Tests;

/// <summary>
/// R110-E regressions for scripts/install-from-github.sh: documented --profile selection,
/// literal (never evaluated) handling of hostile-looking file paths, and symlink-safe
/// Enterprise provisioning under /etc/locktier.
/// </summary>
public sealed class R110EInstallerScriptTests
{
    [Fact]
    public void Install_from_github_parses_profile_option_without_evaluating_path_arguments()
    {
        var bash = FindBash();
        if (bash is null)
        {
            return;
        }

        var root = RepositoryRoot();
        var script = File.ReadAllText(Path.Combine(root, "scripts", "install-from-github.sh"))
            .Replace("\r\n", "\n", StringComparison.Ordinal);
        var dispatch = script.IndexOf("case \"$(uname -s)\"", StringComparison.Ordinal);
        Assert.True(dispatch > 0, "install-from-github.sh no longer has the expected dispatch marker");
        var parser = script[..dispatch];
        Assert.Contains("apply_profile()", parser, StringComparison.Ordinal);
        Assert.Contains("--profile)", parser, StringComparison.Ordinal);
        Assert.Contains("--profile=*)", parser, StringComparison.Ordinal);

        var temp = Path.Combine(Path.GetTempPath(), $"r110e-installer-{Guid.NewGuid():N}");
        Directory.CreateDirectory(temp);
        try
        {
            var harness = Path.Combine(temp, "parser-harness.sh");
            File.WriteAllText(
                harness,
                parser +
                "printf 'mode=%s\\nhooks=%s\\nblackbox=%s\\ndkg=%s\\nlicense=%s\\npolicy=%s\\n' " +
                "\"$mode\" \"$install_hooks\" \"$install_blackbox\" \"$install_dkg\" \"$license_file\" \"$policy_file\"\n");

            var weirdLicense = "my license $(touch pwned-license) `touch pwned-backtick`.key";
            var weirdPolicy = "-policy $(id) `id`; echo pwned.json";

            var slim = RunBash(bash, temp, harness, "--profile", "slim");
            Assert.Equal(0, slim.ExitCode);
            Assert.Contains("mode=slim", slim.StdOut, StringComparison.Ordinal);
            Assert.Contains("hooks=false", slim.StdOut, StringComparison.Ordinal);

            // --license-file/--policy-file switch mode to enterprise; path values must stay literal and unexecuted.
            var literals = RunBash(bash, temp, harness, "--license-file", weirdLicense, "--policy-file", weirdPolicy);
            Assert.Equal(0, literals.ExitCode);
            Assert.Contains("license=" + weirdLicense, literals.StdOut, StringComparison.Ordinal);
            Assert.Contains("policy=" + weirdPolicy, literals.StdOut, StringComparison.Ordinal);
            Assert.False(File.Exists(Path.Combine(temp, "pwned-license")));
            Assert.False(File.Exists(Path.Combine(temp, "pwned-backtick")));
            Assert.False(File.Exists(Path.Combine(temp, "pwned.json")));

            var enterprise = RunBash(bash, temp, harness, "--profile=enterprise");
            Assert.Equal(0, enterprise.ExitCode);
            Assert.Contains("mode=enterprise", enterprise.StdOut, StringComparison.Ordinal);
            Assert.Contains("hooks=true", enterprise.StdOut, StringComparison.Ordinal);

            var partial = RunBash(bash, temp, harness, "--profile", "partial");
            Assert.Equal(0, partial.ExitCode);
            Assert.Contains("mode=partial", partial.StdOut, StringComparison.Ordinal);
            Assert.Contains("hooks=false", partial.StdOut, StringComparison.Ordinal);

            var unknown = RunBash(bash, temp, harness, "--profile", "slim;touch pwned-profile");
            Assert.NotEqual(0, unknown.ExitCode);
            Assert.Contains("Unknown profile", unknown.StdErr, StringComparison.Ordinal);
            Assert.False(File.Exists(Path.Combine(temp, "pwned-profile")));

            var missing = RunBash(bash, temp, harness, "--profile");
            Assert.NotEqual(0, missing.ExitCode);
            Assert.Contains("--profile requires a profile name", missing.StdErr, StringComparison.Ordinal);

            var empty = RunBash(bash, temp, harness, "--profile=");
            Assert.NotEqual(0, empty.ExitCode);
        }
        finally
        {
            try { Directory.Delete(temp, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Install_from_github_provisioning_rejects_symlinked_targets_and_leading_dash_sources()
    {
        var root = RepositoryRoot();
        var script = File.ReadAllText(Path.Combine(root, "scripts", "install-from-github.sh"))
            .Replace("\r\n", "\n", StringComparison.Ordinal);
        var start = script.IndexOf("provision_enterprise_unix_files() {", StringComparison.Ordinal);
        Assert.True(start >= 0);
        var end = script.IndexOf("\n}\n", start, StringComparison.Ordinal);
        Assert.True(end > start);
        var body = script[start..end];

        Assert.Contains("[[ -L /etc/locktier ||", body, StringComparison.Ordinal);
        Assert.Contains("[[ -f $license_file && ! -L $license_file ]]", body, StringComparison.Ordinal);
        Assert.Contains("[[ -f $policy_file && ! -L $policy_file ]]", body, StringComparison.Ordinal);
        Assert.Contains("[[ ! -L /etc/locktier/license.key ]]", body, StringComparison.Ordinal);
        Assert.Contains("[[ ! -L /etc/locktier/managed-policy.json ]]", body, StringComparison.Ordinal);
        Assert.Contains("[[ $license_src == /* ]] || license_src=\"./$license_src\"", body, StringComparison.Ordinal);
        Assert.Contains("[[ $policy_src == /* ]] || policy_src=\"./$policy_src\"", body, StringComparison.Ordinal);
        Assert.Contains("sudo install -m 0644 \"$license_src\" /etc/locktier/license.key", body, StringComparison.Ordinal);
        Assert.Contains("sudo install -m 0644 \"$policy_src\" /etc/locktier/managed-policy.json", body, StringComparison.Ordinal);
    }

    private static string? FindBash()
    {
        if (OperatingSystem.IsWindows())
        {
            foreach (var candidate in new[]
                     {
                         @"C:\Program Files\Git\bin\bash.exe",
                         @"C:\Program Files\Git\usr\bin\bash.exe",
                         @"C:\Program Files (x86)\Git\bin\bash.exe",
                     })
            {
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
        }

        foreach (var candidate in new[] { "/bin/bash", "/usr/bin/bash" })
        {
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        var path = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        foreach (var dir in path.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            foreach (var name in new[] { "bash", "bash.exe" })
            {
                try
                {
                    var candidate = Path.Combine(dir, name);
                    if (File.Exists(candidate))
                    {
                        return candidate;
                    }
                }
                catch (ArgumentException)
                {
                }
            }
        }

        return null;
    }

    private static (int ExitCode, string StdOut, string StdErr) RunBash(
        string bash, string workingDirectory, string harness, params string[] arguments)
    {
        var psi = new ProcessStartInfo
        {
            FileName = bash,
            WorkingDirectory = workingDirectory,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add(harness);
        foreach (var argument in arguments)
        {
            psi.ArgumentList.Add(argument);
        }

        using var process = Process.Start(psi) ?? throw new InvalidOperationException("failed to start bash");
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(30_000))
        {
            try { process.Kill(entireProcessTree: true); } catch { }
            throw new TimeoutException($"installer parser harness timed out: {harness}");
        }

        return (process.ExitCode, stdout.GetAwaiter().GetResult(), stderr.GetAwaiter().GetResult());
    }

    private static string RepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "LockTier.sln")))
        {
            directory = directory.Parent;
        }

        Assert.NotNull(directory);
        return directory!.FullName;
    }
}
