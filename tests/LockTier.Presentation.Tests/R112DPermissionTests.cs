// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

[Collection("R112DWarmEndpoint")]
public sealed class R112DPermissionTests
{
    private static void GrantOtherPrincipalsRead(string filePath)
    {
        if (OperatingSystem.IsWindows())
        {
            var info = new FileInfo(filePath);
            var security = info.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.Read,
                AccessControlType.Allow));
            info.SetAccessControl(security);
        }
        else
        {
            File.SetUnixFileMode(
                filePath,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        }
    }

    private static void GrantOtherPrincipalsDirectoryWrite(string directory)
    {
        if (OperatingSystem.IsWindows())
        {
            var info = new DirectoryInfo(directory);
            var security = info.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.WriteData | FileSystemRights.AppendData,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            info.SetAccessControl(security);
        }
        else
        {
            File.SetUnixFileMode(
                directory,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                UnixFileMode.GroupWrite | UnixFileMode.OtherWrite);
        }
    }

    [Fact]
    public async Task R112D_04_rejects_descriptor_readable_by_other_local_principals()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.BenignScoreJson));
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            R112DTestSupport.WriteDescriptor(descriptorPath, server.Port);
            GrantOtherPrincipalsRead(descriptorPath);

            var result = await NeuralGuardClient.TryScoreViaRunningSidecarAsync(
                R112DTestSupport.NewEvent(),
                timeoutMs: 500,
                descriptorPath: descriptorPath);

            Assert.Null(result);
            Assert.Equal(0, server.RequestCount);
        }
        finally
        {
            R112DTestSupport.ClearProcessResolverHook();
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task R112D_04_rejects_descriptor_in_directory_writable_by_other_local_principals()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.BenignScoreJson));
            var sharedDir = Directory.CreateDirectory(Path.Combine(root, "shared")).FullName;
            GrantOtherPrincipalsDirectoryWrite(sharedDir);
            var descriptorPath = Path.Combine(sharedDir, "neurald-endpoint.json");
            R112DTestSupport.WriteDescriptor(descriptorPath, server.Port);

            // Isolate the parent-directory check from the file ACL check: give the file itself
            // a strict owner-only DACL while the containing directory remains writable by others.
            if (OperatingSystem.IsWindows())
            {
                var info = new FileInfo(descriptorPath);
                var security = info.GetAccessControl();
                security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                using var identity = WindowsIdentity.GetCurrent();
                security.AddAccessRule(new FileSystemAccessRule(
                    identity.User!,
                    FileSystemRights.FullControl,
                    AccessControlType.Allow));
                info.SetAccessControl(security);
            }
            else
            {
                File.SetUnixFileMode(descriptorPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            var result = await NeuralGuardClient.TryScoreViaRunningSidecarAsync(
                R112DTestSupport.NewEvent(),
                timeoutMs: 500,
                descriptorPath: descriptorPath);

            Assert.Null(result);
            Assert.Equal(0, server.RequestCount);
        }
        finally
        {
            R112DTestSupport.ClearProcessResolverHook();
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Theory]
    [InlineData(UnixFileMode.UserRead | UnixFileMode.UserWrite, true)]
    [InlineData(UnixFileMode.UserRead, true)]
    [InlineData(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead, false)]
    [InlineData(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherRead, false)]
    [InlineData(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupWrite, false)]
    [InlineData(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherExecute, false)]
    [InlineData(UnixFileMode.GroupRead | UnixFileMode.OtherRead, false)]
    [InlineData(UnixFileMode.None, false)]
    public void R112D_04_unix_file_mode_requires_owner_only_readable_descriptor(UnixFileMode mode, bool expected)
    {
        Assert.Equal(expected, NeuralGuardClient.IsStrictUnixEndpointFileMode(mode));
    }

    [Theory]
    [InlineData(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, true)]
    [InlineData(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.OtherRead | UnixFileMode.OtherExecute, true)]
    [InlineData(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupWrite, false)]
    [InlineData(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.OtherWrite, false)]
    [InlineData(UnixFileMode.UserRead | UnixFileMode.UserWrite, false)]
    public void R112D_04_unix_directory_mode_blocks_group_or_other_write(UnixFileMode mode, bool expected)
    {
        Assert.Equal(expected, NeuralGuardClient.IsStrictUnixEndpointDirectoryMode(mode));
    }

    [Fact]
    public async Task R112D_04_accepts_hardened_owner_only_descriptor()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.BenignScoreJson));
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            R112DTestSupport.WriteDescriptor(descriptorPath, server.Port);
            R112DTestSupport.HardenFile(descriptorPath);

            var result = await NeuralGuardClient.TryScoreViaRunningSidecarAsync(
                R112DTestSupport.NewEvent(),
                timeoutMs: 500,
                descriptorPath: descriptorPath);

            Assert.NotNull(result);
            Assert.Equal(1, server.RequestCount);
        }
        finally
        {
            R112DTestSupport.ClearProcessResolverHook();
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }
}
