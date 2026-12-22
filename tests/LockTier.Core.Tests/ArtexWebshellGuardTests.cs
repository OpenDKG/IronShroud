// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Core.Enforcement;
using Xunit;

namespace LockTier.Core.Tests;

public sealed class ArtexWebshellGuardTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);

    [Theory]
    [InlineData(@"C:\Windows\System32\inetsrv\w3wp.exe", @"C:\Windows\System32\cmd.exe")]
    [InlineData(@"C:\Windows\System32\inetsrv\w3wp.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")]
    [InlineData(@"C:\Windows\System32\inetsrv\w3wp.exe", @"C:\Windows\System32\whoami.exe")]
    [InlineData(@"C:\Windows\System32\inetsrv\w3wp.exe", @"C:\Windows\Temp\stage.exe")]
    [InlineData("/usr/sbin/nginx", "/bin/bash")]
    [InlineData("/usr/sbin/php-fpm", "/bin/sh")]
    [InlineData("/usr/sbin/apache2", "/usr/bin/curl")]
    [InlineData("/usr/sbin/httpd", "/usr/bin/ncat")]
    public void Web_server_spawning_shell_recon_or_staging_is_blocked(string parent, string child)
    {
        var decision = AgentProcessSpawnPolicy.Evaluate(new ProcessSpawnEvent(4200, 1100, child, parent, Now));

        Assert.Equal(ProcessSpawnVerdict.Block, decision.Verdict);
        Assert.Contains("ARTEX/AOF", decision.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Explicit_operator_allowlist_overrides_webshell_block()
    {
        var decision = AgentProcessSpawnPolicy.Evaluate(
            new ProcessSpawnEvent(4201, 1100, @"C:\Windows\System32\cmd.exe", @"C:\Windows\System32\inetsrv\w3wp.exe", Now),
            allowlist: [@"C:\Windows\System32\cmd.exe"]);

        Assert.Equal(ProcessSpawnVerdict.Allow, decision.Verdict);
    }

    [Theory]
    [InlineData(@"C:\Program Files\dotnet\dotnet.exe", @"C:\Program Files\Git\cmd\git.exe")]
    [InlineData(@"C:\Program Files\nodejs\node.exe", @"C:\Program Files\Git\cmd\git.exe")]
    [InlineData(@"C:\Users\dev\AppData\Local\Programs\cursor\Cursor.exe", @"C:\Program Files\Git\cmd\git.exe")]
    public void Legitimate_developer_workflows_are_not_blocked(string parent, string child)
    {
        var decision = AgentProcessSpawnPolicy.Evaluate(new ProcessSpawnEvent(4300, 1200, child, parent, Now));

        Assert.NotEqual(ProcessSpawnVerdict.Block, decision.Verdict);
    }
}
