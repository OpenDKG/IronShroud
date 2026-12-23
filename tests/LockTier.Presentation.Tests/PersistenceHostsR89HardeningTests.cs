// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class PersistenceHostsR89HardeningTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r89-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    private (PersistenceAndHostsGuard Guard, string Hosts, string Startup) NewGuard(string hostsContent)
    {
        var hosts = Path.Combine(_tempDir.FullName, "hosts");
        var startup = Directory.CreateDirectory(Path.Combine(_tempDir.FullName, "Startup")).FullName;
        File.WriteAllText(hosts, hostsContent, new UTF8Encoding(false));
        var guard = new PersistenceAndHostsGuard(
            Path.Combine(_tempDir.FullName, "state.json"),
            hosts,
            [startup]);
        return (guard, hosts, startup);
    }

    [Fact]
    public void Hosts_guard_detects_existing_domain_ip_change_and_single_label_entries()
    {
        var (guard, hosts, _) = NewGuard("127.0.0.1 localhost\n10.0.0.10 bank.example.com\n");
        Assert.Empty(guard.CheckForChanges());

        // Redirect an already-known domain to a new IP, and add single-label hosts entries.
        File.WriteAllText(
            hosts,
            "127.0.0.1 localhost\n10.0.0.66 bank.example.com\n10.0.0.77 wpad\n10.0.0.88 intranet\n",
            new UTF8Encoding(false));
        var findings = guard.CheckForChanges();

        Assert.Contains(findings, f =>
            f.SourceLabel == "Hosts Tamper Guard" &&
            f.Indicator == "ioc:behavior:hosts-file-tampered" &&
            f.Summary.Contains("bank.example.com", StringComparison.Ordinal) &&
            f.Summary.Contains("10.0.0.66", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Indicator == "ioc:domain:wpad");
        Assert.Contains(findings, f => f.Indicator == "ioc:domain:intranet");

        // Same state again: no repeat alerts. Comment-only edits and benign hosts entries are ignored.
        Assert.Empty(guard.CheckForChanges());
        File.WriteAllText(
            hosts,
            "# managed by admin\n127.0.0.1 localhost\n10.0.0.66 bank.example.com\n10.0.0.77 wpad\n10.0.0.88 intranet\n192.168.1.5 host.docker.internal\n",
            new UTF8Encoding(false));
        Assert.Empty(guard.CheckForChanges());
    }

    [Fact]
    public void Startup_guard_detects_vendor_like_prefixed_persistence_entries()
    {
        var (guard, _, startup) = NewGuard("127.0.0.1 localhost\n");
        Assert.Empty(guard.CheckForChanges());

        File.WriteAllText(Path.Combine(startup, "desktop.ini"), "[.ShellClassInfo]");
        File.WriteAllText(Path.Combine(startup, "MicrosoftEdgeUpdateHelper.exe"), "payload-one");
        File.WriteAllText(Path.Combine(startup, "LockTier-helper.ps1"), "Write-Host payload-two");
        File.WriteAllText(Path.Combine(startup, "Steam_Launcher.bat"), "payload-three");

        var findings = guard.CheckForChanges();
        Assert.DoesNotContain(findings, f => f.FilePath?.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase) ?? false);
        Assert.Contains(findings, f => f.FilePath?.EndsWith("MicrosoftEdgeUpdateHelper.exe", StringComparison.OrdinalIgnoreCase) ?? false);
        Assert.Contains(findings, f => f.FilePath?.EndsWith("LockTier-helper.ps1", StringComparison.OrdinalIgnoreCase) ?? false);
        Assert.Contains(findings, f => f.FilePath?.EndsWith("Steam_Launcher.bat", StringComparison.OrdinalIgnoreCase) ?? false);
        Assert.All(findings, f => Assert.Equal("Persistence Guard", f.SourceLabel));

        // Baseline updated; no duplicate alert until content changes.
        Assert.Empty(guard.CheckForChanges());
        File.WriteAllText(Path.Combine(startup, "Steam_Launcher.bat"), "payload-three-changed");
        var changed = guard.CheckForChanges();
        Assert.Contains(changed, f => f.FilePath?.EndsWith("Steam_Launcher.bat", StringComparison.OrdinalIgnoreCase) ?? false);
    }

    [Fact]
    public void AntiRansomware_mass_benign_renames_have_zero_alerts_while_burst_and_extensions_alert()
    {
        using var watcher = new AntiRansomwareWatcher(_ => { }, watchedPaths: Array.Empty<string>());
        var baseTime = DateTimeOffset.UtcNow;
        var alerts = new List<RansomwareAlert>();

        string[] benignPaths =
        [
            @"C:\repo\.git\objects\ab\cdef0123456789",
            @"C:\repo\node_modules\pkg\index.js",
            @"C:\repo\bin\Debug\app.dll",
            @"C:\repo\obj\Release\app.pdb",
            @"C:\repo\target\debug\app.exe",
            @"C:\Users\u\Documents\~$report.docx",
            @"C:\Users\u\Documents\report.tmp",
            @"C:\Users\u\Documents\report.part",
        ];
        for (var i = 0; i < 60; i++)
        {
            var path = benignPaths[i % benignPaths.Length];
            alerts.AddRange(watcher.EvaluateFileEvents(path, isRename: true, baseTime.AddMilliseconds(i * 10)));
        }

        Assert.Empty(alerts);

        // Ransomware burst with an unknown extension in Documents must alert.
        RansomwareAlert? burst = null;
        for (var i = 0; i < 9; i++)
        {
            var found = watcher.EvaluateFileEvents(
                $@"C:\Users\demo\Documents\invoice{i}.pdf.weirdext",
                isRename: true,
                baseTime.AddSeconds(1).AddMilliseconds(i * 40));
            burst ??= found.FirstOrDefault(a => a.Indicator == "ioc:behavior:ransomware-mass-rename-burst");
        }

        Assert.NotNull(burst);
        Assert.Equal("Ransomware Burst Guard", burst!.Reason);

        // Known extensions and ransom-note drops still alert; markdown recovery docs do not.
        Assert.NotNull(watcher.EvaluateFileEvent(@"C:\Users\demo\Documents\report.docx.lockbit", isRename: true));
        Assert.NotNull(watcher.EvaluateFileEvent(@"C:\Users\demo\Desktop\README_FOR_DECRYPT.txt", isRename: false));
        Assert.Null(watcher.EvaluateFileEvent(@"C:\Users\demo\Desktop\how_to_recover.md", isRename: false));
    }
}
