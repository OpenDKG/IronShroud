// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using Xunit;

namespace LockTier.Service.Hosting.Tests;

/// <summary>
/// LockTier.Service targets net10.0-windows and net10.0. Any release or developer command that
/// publishes or runs it must pin the Windows framework; without <c>-f net10.0-windows</c> the
/// publish fails with NETSDK1129 (validated on Linux: the unqualified publish exits 1). This
/// check runs on every OS in the portable suite so the scripts cannot drift again.
/// </summary>
public sealed class ReleaseScriptTests
{
    public static TheoryData<string> WindowsServiceScripts => new(
        "scripts/build-release.ps1",
        "scripts/publish-setup.ps1",
        "scripts/build-msix.ps1",
        "scripts/run-service.ps1");

    [Theory]
    [MemberData(nameof(WindowsServiceScripts))]
    public void Windows_service_publish_and_run_commands_specify_the_framework(string relativePath)
    {
        var script = Path.Combine(RepositoryRoot(), relativePath.Replace('/', Path.DirectorySeparatorChar));
        Assert.True(File.Exists(script), $"missing {relativePath}");
        var text = File.ReadAllText(script)
            .Replace("`\r\n", " ", StringComparison.Ordinal)
            .Replace("`\n", " ", StringComparison.Ordinal);

        var commands = text.Split('\n')
            .Select(line => line.Trim())
            .Where(line => (line.Contains("LockTier.Service", StringComparison.Ordinal) ||
                            line.Contains("$serviceProject", StringComparison.Ordinal)) &&
                           (line.Contains("publish", StringComparison.Ordinal) ||
                            line.Contains("\"run\"", StringComparison.Ordinal)))
            .ToList();

        Assert.NotEmpty(commands);
        Assert.All(commands, line => Assert.Contains("net10.0-windows", line, StringComparison.Ordinal));
    }

    [Fact]
    public void Unix_install_scripts_keep_user_writable_tool_dirs_after_system_tools()
    {
        var root = RepositoryRoot();
        var installGithub = File.ReadAllText(Path.Combine(root, "scripts", "install-from-github.sh"));
        var functionStart = installGithub.IndexOf("ensure_unix_prerequisites() {", StringComparison.Ordinal);
        Assert.True(functionStart >= 0);
        var exportIndex = installGithub.IndexOf("export PATH=", functionStart, StringComparison.Ordinal);
        Assert.True(exportIndex >= 0);
        var lineEnd = installGithub.IndexOf('\n', exportIndex);
        var pathLine = installGithub[exportIndex..(lineEnd < 0 ? installGithub.Length : lineEnd)];
        Assert.Contains("/usr/bin", pathLine, StringComparison.Ordinal);
        var systemIndex = pathLine.IndexOf("/usr/bin", StringComparison.Ordinal);
        var homeIndex = pathLine.IndexOf("$HOME/.local", StringComparison.Ordinal);
        Assert.True(homeIndex < 0 || systemIndex < homeIndex,
            $"user-writable HOME path must not precede /usr/bin in prereq PATH: {pathLine}");

        var installCli = File.ReadAllText(Path.Combine(root, "scripts", "install-cli.sh"));
        Assert.Contains("export PATH=\"/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin\"", installCli, StringComparison.Ordinal);
        Assert.DoesNotContain("export PATH=\"$HOME/", installGithub, StringComparison.Ordinal);
    }

    [Fact]
    public void Setup_publish_generates_and_embeds_the_payload_sha256_manifest()
    {
        var root = RepositoryRoot();
        var publish = File.ReadAllText(Path.Combine(root, "scripts", "publish-setup.ps1"));
        Assert.Contains("payload-sha256.json", publish, StringComparison.Ordinal);
        Assert.Contains("Get-FileHash", publish, StringComparison.Ordinal);
        Assert.Contains("LockTierPayloadHashManifest", publish, StringComparison.Ordinal);

        var csproj = File.ReadAllText(Path.Combine(root, "src", "LockTier.Setup", "LockTier.Setup.csproj"));
        Assert.Contains("LockTierPayloadHashManifest", csproj, StringComparison.Ordinal);
        Assert.Contains("LogicalName=\"LockTier.Setup.Payload.payload-sha256.json\"", csproj, StringComparison.Ordinal);

        var installer = File.ReadAllText(Path.Combine(root, "src", "LockTier.Setup", "SetupInstaller.cs"));
        Assert.Contains("embedded payload-sha256.json manifest is missing", installer, StringComparison.Ordinal);
        Assert.Contains("unexpected file", installer, StringComparison.Ordinal);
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
