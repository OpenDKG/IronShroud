// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Text;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class OsHardeningAuditorR87HardeningTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r87-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    private static HardeningCheckItem Check(IReadOnlyList<HardeningCheckItem> checks, string id) =>
        checks.Single(c => c.Id == id);

    [Fact]
    public void Windows_audit_marks_indeterminate_registry_reads_as_warnings_not_pass()
    {
        var checks = OsHardeningAuditor.BuildWindowsChecks(
            (_, _) => new WindowsRegistryRead(Succeeded: false, Value: null),
            privacyShieldActive: () => false);

        Assert.Equal(5, checks.Count);
        Assert.Equal("WARN", Check(checks, "win.defender.rtp").Status);
        Assert.Equal("WARN", Check(checks, "win.defender.cfa").Status);
        Assert.Equal("WARN", Check(checks, "win.lsa.ppl").Status);
        Assert.Equal("WARN", Check(checks, "win.smb1").Status);
        Assert.Equal("WARN", Check(checks, "locktier.dns").Status);
        Assert.Contains("Could not verify", Check(checks, "win.defender.rtp").Detail, StringComparison.Ordinal);
        Assert.Contains("Could not verify", Check(checks, "win.smb1").Detail, StringComparison.Ordinal);
        Assert.Contains("missing, disabled, or unreadable", Check(checks, "locktier.dns").Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void Windows_audit_passes_only_verified_hardened_values()
    {
        WindowsRegistryRead Reader(string key, string value) => value switch
        {
            "DisableRealtimeMonitoring" => new WindowsRegistryRead(true, 0),
            "EnableControlledFolderAccess" => new WindowsRegistryRead(true, 1),
            "RunAsPPL" => new WindowsRegistryRead(true, 1),
            "SMB1" => new WindowsRegistryRead(true, 0),
            _ => new WindowsRegistryRead(false, null),
        };

        var hardened = OsHardeningAuditor.BuildWindowsChecks(Reader, () => true);
        Assert.All(hardened, c => Assert.Equal("PASS", c.Status));

        WindowsRegistryRead WeakReader(string key, string value) => value switch
        {
            "DisableRealtimeMonitoring" => new WindowsRegistryRead(true, 1),
            "EnableControlledFolderAccess" => new WindowsRegistryRead(true, 0),
            "RunAsPPL" => new WindowsRegistryRead(true, 0),
            "SMB1" => new WindowsRegistryRead(true, 1),
            _ => new WindowsRegistryRead(false, null),
        };
        var weak = OsHardeningAuditor.BuildWindowsChecks(WeakReader, () => false);
        Assert.Equal("WARN", Check(weak, "win.defender.rtp").Status);
        Assert.Equal("WARN", Check(weak, "win.defender.cfa").Status);
        Assert.Equal("WARN", Check(weak, "win.lsa.ppl").Status);
        Assert.Equal("WARN", Check(weak, "win.smb1").Status);
        Assert.Equal("WARN", Check(weak, "locktier.dns").Status);

        var pplBootLock = OsHardeningAuditor.BuildWindowsChecks(
            (_, value) => value == "RunAsPPL"
                ? new WindowsRegistryRead(true, 2)
                : new WindowsRegistryRead(true, 0),
            () => true);
        Assert.Equal("PASS", Check(pplBootLock, "win.lsa.ppl").Status);
    }

    [Fact]
    public void Windows_cfa_check_honors_group_policy_override_audit_mode_and_fallback()
    {
        // Policy key enables CFA even if local Defender key is unreadable or 0.
        var policyEnabled = OsHardeningAuditor.BuildWindowsChecks(
            (key, value) => value == "EnableControlledFolderAccess" && key.StartsWith(@"SOFTWARE\Policies\", StringComparison.OrdinalIgnoreCase)
                ? new WindowsRegistryRead(true, 1)
                : new WindowsRegistryRead(false, null),
            () => true,
            readCfaFallback: null);
        Assert.Equal("PASS", Check(policyEnabled, "win.defender.cfa").Status);

        // Fallback resolves CFA = 1 when both registry keys are ACL-locked for non-admin users.
        var fallbackEnabled = OsHardeningAuditor.BuildWindowsChecks(
            (_, _) => new WindowsRegistryRead(false, null),
            () => true,
            readCfaFallback: () => 1);
        Assert.Equal("PASS", Check(fallbackEnabled, "win.defender.cfa").Status);

        // Audit mode (2) reports a specific non-blocking warning instead of "off".
        var auditMode = OsHardeningAuditor.BuildWindowsChecks(
            (_, value) => value == "EnableControlledFolderAccess"
                ? new WindowsRegistryRead(true, 2)
                : new WindowsRegistryRead(true, 0),
            () => true,
            readCfaFallback: null);
        var auditCheck = Check(auditMode, "win.defender.cfa");
        Assert.Equal("WARN", auditCheck.Status);
        Assert.Contains("Audit mode", auditCheck.Detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Privacy_shield_check_requires_enabled_valid_bounded_json_at_active_data_directory()
    {
        var dataDir = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "data")).FullName;
        var file = Path.Combine(dataDir, "privacy-shield.json");

        Assert.False(OsHardeningAuditor.IsPrivacyShieldConfigured(dataDir));

        void Write(string content) => File.WriteAllText(file, content, Encoding.UTF8);

        Write("""{"enabled":true,"profile":"balanced"}""");
        Assert.True(OsHardeningAuditor.IsPrivacyShieldConfigured(dataDir));
        Assert.True(OsHardeningAuditor.IsPrivacyShieldEnabledFile(file));

        Write("""{"enabled":false,"profile":"balanced"}""");
        Assert.False(OsHardeningAuditor.IsPrivacyShieldConfigured(dataDir));

        Write("""{"enabled":"true"}""");
        Assert.False(OsHardeningAuditor.IsPrivacyShieldEnabledFile(file));

        Write("[true]");
        Assert.False(OsHardeningAuditor.IsPrivacyShieldEnabledFile(file));

        Write("{not-json");
        Assert.False(OsHardeningAuditor.IsPrivacyShieldEnabledFile(file));

        Write(string.Empty);
        Assert.False(OsHardeningAuditor.IsPrivacyShieldEnabledFile(file));

        Write("{\"enabled\":true,\"pad\":\"" + new string('x', 300 * 1024) + "\"}");
        Assert.False(OsHardeningAuditor.IsPrivacyShieldEnabledFile(file));
    }

    [Fact]
    public void TryRunOutput_kills_stalled_child_and_returns_within_timeout()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        var sw = Stopwatch.StartNew();
        var stalled = OsHardeningAuditor.TryRunOutput(cmd, "/c ping -n 20 127.0.0.1 >nul", TimeSpan.FromMilliseconds(300));
        sw.Stop();

        Assert.Null(stalled);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(6), $"audit child wait took {sw.Elapsed}");

        var ok = OsHardeningAuditor.TryRunOutput(cmd, "/c echo bounded-ok", TimeSpan.FromSeconds(2));
        Assert.NotNull(ok);
        Assert.Contains("bounded-ok", ok, StringComparison.Ordinal);
    }
}
