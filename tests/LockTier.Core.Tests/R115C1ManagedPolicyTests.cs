// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using LockTier.Core;
using Xunit;

namespace LockTier.Core.Tests;

public sealed class R115C1ManagedPolicyTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r115c1-policy-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    private static LockTierLicenseInfo License(params string[] features) =>
        new(
            IsValid: true,
            Organization: "Acme Corp",
            Tier: "enterprise",
            Seats: 25,
            ExpiresUtc: DateTimeOffset.UtcNow.AddDays(365),
            Features: features,
            StatusMessage: "Active",
            LicenseId: "LIC-R115-C1",
            Modules: features);

    private static LockTierLicenseInfo ExpiredLicense(params string[] features) =>
        new(
            IsValid: false,
            Organization: "Acme Corp",
            Tier: "enterprise",
            Seats: 25,
            ExpiresUtc: DateTimeOffset.UtcNow.AddDays(-1),
            Features: Array.Empty<string>(),
            StatusMessage: "Expired",
            LicenseId: "LIC-R115-C1",
            Modules: Array.Empty<string>());

    private string Probe(string name, string content)
    {
        var path = Path.Combine(_tempDir.FullName, name);
        File.WriteAllText(path, content);
        return path;
    }

    private static void AssertFailClosed(EnterpriseManagedPolicy policy)
    {
        Assert.True(policy.IsEnforced, policy.StatusMessage);
        Assert.True(policy.SuppressUserPrompts, policy.StatusMessage);
        Assert.True(policy.LockProtectionOn, policy.StatusMessage);
        Assert.True(policy.LockPrivacyShieldOn, policy.StatusMessage);
        Assert.True(policy.ForceStrictOffline, policy.StatusMessage);
        Assert.True(policy.ForceNeuralGuardOn, policy.StatusMessage);
        Assert.True(policy.EnforceCircuitBreaker, policy.StatusMessage);
        Assert.Equal(1, policy.CircuitBreakerMaxDenials);
        Assert.True(policy.ForceOutboundPiiDlp, policy.StatusMessage);
        Assert.True(policy.ForceInboundPiiDlp, policy.StatusMessage);
        Assert.True(policy.RequireGatewayAuth, policy.StatusMessage);
        Assert.True(policy.EnforceApprovedMcpOnly, policy.StatusMessage);
        Assert.Null(policy.FleetEndpoint);
    }

    [Theory]
    [InlineData("corrupt.json", "{\"suppressUserPrompts\":true")]
    [InlineData("duplicate.json", """{"suppressUserPrompts":false,"suppressUserPrompts":true}""")]
    [InlineData("duplicate-case.json", """{"SuppressUserPrompts":false,"suppressUserPrompts":false}""")]
    [InlineData("typed-bool.json", """{"suppressUserPrompts":"false"}""")]
    [InlineData("array.json", "[]")]
    [InlineData("empty.json", "")]
    public void Corrupt_duplicate_or_ambiguous_policy_fails_closed_and_suppresses_prompts(string name, string content)
    {
        var path = Probe(name, content);
        AssertFailClosed(EnterpriseManagedPolicy.Load(License("managed-policy"), path));
    }

    [Fact]
    public void Policy_deployed_without_feature_license_or_with_expired_license_fails_closed_and_suppresses_prompts()
    {
        var path = Probe("valid.json", """{"suppressUserPrompts":false}""");
        AssertFailClosed(EnterpriseManagedPolicy.Load(License("dlp"), path));
        AssertFailClosed(EnterpriseManagedPolicy.Load(LockTierLicenseInfo.Community(), path));
        AssertFailClosed(EnterpriseManagedPolicy.Load(ExpiredLicense("managed-policy"), path));
    }

    [Theory]
    [InlineData("""{"suppressUserPrompts":true}""", true)]
    [InlineData("""{"suppressUserPrompts":false}""", false)]
    [InlineData("""{"suppressUserPrompts":TRUE}""", null)]
    [InlineData("""{"lockProtectionOn":true}""", false)]
    public void Valid_policy_roundtrips_suppress_user_prompts_or_fails_closed_when_invalid(string content, bool? expected)
    {
        var path = Probe($"valid-{Guid.NewGuid():N}.json", content);
        var policy = EnterpriseManagedPolicy.Load(License("managed-policy"), path);

        if (expected is null)
        {
            AssertFailClosed(policy);
            return;
        }

        Assert.True(policy.IsEnforced, policy.StatusMessage);
        Assert.DoesNotContain("Failing closed", policy.StatusMessage, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(expected.Value, policy.SuppressUserPrompts);
    }

    [Fact]
    public void Absent_policy_is_inactive_and_does_not_suppress_prompts()
    {
        var policy = EnterpriseManagedPolicy.Load(License("managed-policy"), Path.Combine(_tempDir.FullName, "absent.json"));
        Assert.False(policy.IsEnforced);
        Assert.False(policy.SuppressUserPrompts);
    }

    [Fact]
    public void Missing_policy_under_dangling_reparse_ancestor_fails_closed_instead_of_inactive()
    {
        var target = Path.Combine(_tempDir.FullName, "missing-target");
        var link = Path.Combine(_tempDir.FullName, "policy-link");
        CreateDirectoryReparsePoint(link, target);
        try
        {
            var policyPath = Path.Combine(link, "managed-policy.json");
            AssertFailClosed(EnterpriseManagedPolicy.Load(License("managed-policy"), policyPath));
        }
        finally
        {
            RemoveDirectoryReparsePoint(link);
        }
    }

    [Fact]
    public void Dangling_policy_symlink_fails_closed_instead_of_inactive()
    {
        var target = Path.Combine(_tempDir.FullName, "missing-policy-target.json");
        var link = Path.Combine(_tempDir.FullName, "dangling-policy.json");
        try
        {
            File.CreateSymbolicLink(link, target);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PlatformNotSupportedException)
        {
            // Windows without SeCreateSymbolicLinkPrivilege / Developer Mode cannot create file symlinks.
            return;
        }

        try
        {
            Assert.True(Path.Exists(link), "Dangling symlink entry should exist.");
            AssertFailClosed(EnterpriseManagedPolicy.Load(License("managed-policy"), link));
        }
        finally
        {
            try { File.Delete(link); } catch { }
        }
    }

    private static void CreateDirectoryReparsePoint(string linkPath, string targetPath)
    {
        if (OperatingSystem.IsWindows())
        {
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = $"/c mklink /J \"{linkPath}\" \"{targetPath}\"",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            })!;
            process.WaitForExit(15_000);
            Assert.Equal(0, process.ExitCode);
            return;
        }

        Directory.CreateSymbolicLink(linkPath, targetPath);
    }

    private static void RemoveDirectoryReparsePoint(string linkPath)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                if (!Directory.Exists(linkPath))
                {
                    return;
                }

                using var process = Process.Start(new ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = $"/c rmdir \"{linkPath}\"",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                })!;
                process.WaitForExit(15_000);
                return;
            }

            Directory.Delete(linkPath);
        }
        catch
        {
        }
    }
}
