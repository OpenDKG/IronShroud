// SPDX-License-Identifier: GPL-3.0-or-later
using Ironshroud.Infrastructure.Windows.Ipc;
using Xunit;

namespace Ironshroud.Infrastructure.Windows.Tests;

public sealed class WindowsPipeCallerPeerTests
{
    private const string Sid = "S-1-5-21-1000-2000-3000-1001";
    private const string InstalledDir = @"C:\Program Files\Ironshroud";

    [Theory]
    [InlineData(@"C:\Program Files\Ironshroud\Ironshroud.Desktop.exe")]
    [InlineData(@"C:\Program Files\Ironshroud\Ironshroud.Setup.exe")]
    [InlineData(@"C:\Program Files\Ironshroud\Ironshroud.Service.exe")]
    [InlineData(@"C:\Program Files\Ironshroud\Ironshroud.McpGuard.exe")]
    [InlineData(@"C:\Users\alice\AppData\Local\Programs\Ironshroud\Ironshroud.Desktop.exe")]
    [InlineData(@"C:\Users\alice\AppData\Local\Programs\Ironshroud\Ironshroud-Setup.exe")]
    [InlineData(@"C:\Users\alice\AppData\Local\Programs\Ironshroud\Ironshroud.McpGuard.exe")]
    public void Installed_ironshroud_clients_in_service_directory_receive_write_access(string clientPath)
    {
        var caller = WindowsPipeCaller.ForPeer(Sid, clientPath, @"C:\Program Files\Ironshroud\Service", isElevatedAdmin: false, trustedClientsManifestPath: null);

        Assert.True(caller.CanWrite);
        Assert.Null(caller.WriteDenialReason);
        Assert.True(caller.CanReadPrivate);
        Assert.Equal(Sid, caller.Actor);
    }

    [Theory]
    [InlineData(@"C:\Users\alice\AppData\Local\Programs\Python\Python312\python.exe")]
    [InlineData(@"C:\Users\alice\AppData\Local\Programs\Ironshroud\evil.exe")]
    [InlineData(@"C:\Program Files\nodejs\node.exe")]
    [InlineData(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")]
    [InlineData(@"C:\Users\alice\Downloads\Ironshroud.Desktop.exe")]
    [InlineData(@"C:\Users\alice\Downloads\Ironshroud-Setup.exe")]
    [InlineData(@"C:\Users\Public\AppData\Local\Programs\Ironshroud\Ironshroud.Desktop.exe")]
    [InlineData(@"C:\Users\Default\AppData\Local\Programs\Ironshroud\Ironshroud.Desktop.exe")]
    [InlineData(@"C:\Program Files\Ironshroud\..\Evil\Ironshroud.Desktop.exe")]
    [InlineData(null)]
    [InlineData("")]
    public void Non_ironshroud_or_untrusted_same_user_processes_are_read_only(string? clientPath)
    {
        var caller = WindowsPipeCaller.ForPeer(Sid, clientPath, InstalledDir, isElevatedAdmin: false, trustedClientsManifestPath: null);

        Assert.False(caller.CanWrite);
        Assert.NotNull(caller.WriteDenialReason);
        Assert.False(caller.CanReadPrivate);
        Assert.NotNull(caller.ReadDenialReason);
        Assert.Equal(Sid, caller.Actor);
    }

    [Fact]
    public void Pinned_client_hash_rejects_tampered_desktop_binary_and_accepts_matching_hash()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "ironshroud-pipe-h1-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        try
        {
            var fakeClient = Path.Combine(tempRoot, "Ironshroud.Desktop.exe");
            File.WriteAllText(fakeClient, "legitimate-desktop-bytes");
            var expectedHash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(fakeClient)));

            var manifestPath = Path.Combine(tempRoot, "trusted-clients.json");
            File.WriteAllText(manifestPath, System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, string>
            {
                ["Ironshroud.Desktop.exe"] = expectedHash,
            }));

            var okCaller = WindowsPipeCaller.ForPeer(Sid, fakeClient, tempRoot, isElevatedAdmin: false, trustedClientsManifestPath: manifestPath);
            Assert.True(okCaller.CanWrite);

            File.WriteAllText(fakeClient, "tampered-evil-pipe-client");
            var tamperedCaller = WindowsPipeCaller.ForPeer(Sid, fakeClient, tempRoot, isElevatedAdmin: false, trustedClientsManifestPath: manifestPath);
            Assert.False(tamperedCaller.CanWrite);
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Elevated_installer_from_downloads_receives_write_access()
    {
        var caller = WindowsPipeCaller.ForPeer(
            Sid,
            @"C:\Users\alice\Downloads\Ironshroud-Setup.exe",
            InstalledDir,
            isElevatedAdmin: true);

        Assert.True(caller.CanWrite);
        Assert.Null(caller.WriteDenialReason);
        Assert.Equal(Sid, caller.Actor);
    }
}
