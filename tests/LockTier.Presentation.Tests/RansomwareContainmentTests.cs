// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class RansomwareContainmentTests
{
    [Fact]
    public void Protected_system_and_dev_processes_are_never_terminated()
    {
        Assert.True(RansomwareContainment.IsProtectedFromTermination(4, "System", null));
        Assert.True(RansomwareContainment.IsProtectedFromTermination(Environment.ProcessId, "testhost", null));
        Assert.True(RansomwareContainment.IsProtectedFromTermination(1234, "explorer.exe", @"C:\Windows\explorer.exe"));
        Assert.True(RansomwareContainment.IsProtectedFromTermination(2222, "LockTier.Desktop", @"C:\Users\u\AppData\Local\Programs\LockTier\LockTier.Desktop.exe"));
        Assert.True(RansomwareContainment.IsProtectedFromTermination(3333, "devenv.exe", @"C:\Program Files\Microsoft Visual Studio\devenv.exe"));
        Assert.True(RansomwareContainment.IsProtectedFromTermination(4444, "svchost.exe", @"C:\Windows\System32\svchost.exe"));

        var attackerPath = Path.Combine(Path.GetTempPath(), "cryptolocker.exe");
        Assert.False(RansomwareContainment.IsProtectedFromTermination(9876, "cryptolocker.exe", attackerPath));
    }

    [Fact]
    public void Block_mode_terminates_non_system_encryptor_and_reports_blocked_while_audit_mode_only_detects()
    {
        var prevResolver = RansomwareContainment.LockingProcessResolverForTests;
        var prevKill = RansomwareContainment.ProcessTerminatorForTests;
        var killedPids = new List<int>();
        var evilEncryptorPath = Path.Combine(Path.GetTempPath(), "evil_encryptor.exe");
        RansomwareContainment.LockingProcessResolverForTests = _ =>
        [
            (1000, "explorer.exe", @"C:\Windows\explorer.exe"),
            (9999, "evil_encryptor.exe", evilEncryptorPath),
        ];
        RansomwareContainment.ProcessTerminatorForTests = pid =>
        {
            killedPids.Add(pid);
            return true;
        };

        try
        {
            var alert = new RansomwareAlert(
                "ioc:behavior:ransomware-mass-rename-burst",
                "Rapid mass-rename burst (8 files in <= 3s)",
                @"C:\Users\alice\Documents\budget.xlsx.locked",
                "Ransomware Burst Guard");

            var auditResult = RansomwareContainment.TryContain(alert, isBlockMode: false);
            Assert.Equal("DETECTED", auditResult.Action);
            Assert.False(auditResult.ProcessTerminated);
            Assert.Empty(killedPids);

            var blockResult = RansomwareContainment.TryContain(alert, isBlockMode: true);
            Assert.Equal("BLOCKED", blockResult.Action);
            Assert.True(blockResult.ProcessTerminated);
            Assert.Single(killedPids);
            Assert.Equal(9999, killedPids[0]);
            Assert.Contains("evil_encryptor.exe", blockResult.DetailSuffix, StringComparison.Ordinal);
        }
        finally
        {
            RansomwareContainment.LockingProcessResolverForTests = prevResolver;
            RansomwareContainment.ProcessTerminatorForTests = prevKill;
        }
    }
}
