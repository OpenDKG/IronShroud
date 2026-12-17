// SPDX-License-Identifier: GPL-3.0-or-later
using System.Net.Sockets;
using System.Text;
using Ironshroud.Contracts;
using Ironshroud.Contracts.Firewall;
using Ironshroud.Core.Firewall;
using Ironshroud.Core.Protection;
using Ironshroud.Infrastructure.Linux.Diagnostics;
using Ironshroud.Infrastructure.Linux.Systemd;
using Ironshroud.Infrastructure.Unix.Diagnostics;
using Ironshroud.Infrastructure.Unix.Interop;

namespace Ironshroud.Infrastructure.Linux.Tests;

public sealed class SystemdAndPathsTests
{
    [Fact]
    public void PathsResolveOverridesInOrder()
    {
        Assert.Equal("/run/ironshroud/ironshroud.sock", LinuxServicePaths.Resolve("/var/lib/ironshroud", null, null, null).IpcSocketPath);
        Assert.Equal("/run/ironshroud", LinuxServicePaths.Resolve("/var/lib/ironshroud", null, null, null).RunDirectory);
        Assert.Equal("/run/ironshroud", LinuxServicePaths.Resolve("/var/lib/ironshroud", null, "/run/ironshroud:/run/other", null).RunDirectory);
        Assert.Equal("/tmp/r", LinuxServicePaths.Resolve("/var/lib/ironshroud", "/tmp/r", "/run/ironshroud", null).RunDirectory);
        Assert.Equal("/tmp/r/ironshroud.sock", LinuxServicePaths.Resolve("/var/lib/ironshroud", "/tmp/r", null, null).IpcSocketPath);
        Assert.Equal("/x/s.sock", LinuxServicePaths.Resolve("/var/lib/ironshroud", "/tmp/r", null, "/x/s.sock").IpcSocketPath);
        Assert.Equal("/var/lib/ironshroud/filter/managed-rules.json", LinuxServicePaths.Resolve("/var/lib/ironshroud", null, null, null).ManagedRulesFile);
        Assert.Equal("/usr/libexec/ironshroud/ironshroudd", LinuxServicePaths.DaemonPath);
    }

    [Fact]
    public void DataRootOverrideAppliesToUnixOnly()
    {
        Assert.Equal("/tmp/ironshroud-data", IronshroudPaths.MachineDataDirectoryFor(IronshroudPlatform.Linux, "/var/lib", "/tmp/ironshroud-data"));
        Assert.Equal("/var/lib/ironshroud", IronshroudPaths.MachineDataDirectoryFor(IronshroudPlatform.Linux, "/var/lib", " "));
        Assert.EndsWith("Ironshroud", IronshroudPaths.MachineDataDirectoryFor(IronshroudPlatform.Windows, "C:\\ProgramData", "/tmp/x"), StringComparison.Ordinal);
    }

    [Fact]
    public void UnitTextCarriesTheHardeningAndDirectoriesAndRoundTripsExecStart()
    {
        var unit = SystemdUnit.Build("/usr/libexec/ironshroud/ironshroudd", "/var/lib/ironshroud", "/run/ironshroud");

        Assert.Contains("Type=notify", unit, StringComparison.Ordinal);
        Assert.Contains("ExecStart=/usr/libexec/ironshroud/ironshroudd", unit, StringComparison.Ordinal);
        Assert.Contains("Restart=on-failure", unit, StringComparison.Ordinal);
        // A crash leaves the OS resolver on the loopback resolver; recover quickly but keep a bound.
        Assert.Contains("RestartSec=2", unit, StringComparison.Ordinal);
        Assert.Contains("StartLimitIntervalSec=60", unit, StringComparison.Ordinal);
        Assert.Contains("StartLimitBurst=5", unit, StringComparison.Ordinal);
        Assert.Contains("RuntimeDirectory=ironshroud", unit, StringComparison.Ordinal);
        Assert.Contains("StateDirectory=ironshroud", unit, StringComparison.Ordinal);
        Assert.Contains("StateDirectoryMode=0700", unit, StringComparison.Ordinal);
        Assert.Contains("LogsDirectory=ironshroud", unit, StringComparison.Ordinal);
        Assert.Contains("ProtectSystem=strict", unit, StringComparison.Ordinal);
        Assert.Contains("ReadWritePaths=/var/lib/ironshroud /run/ironshroud", unit, StringComparison.Ordinal);

        // PR #276 review, finding 1: resolver paths are optional ("-": a minimal host without
        // NetworkManager or systemd-resolved must not fail with 226/NAMESPACE); Ironshroud's own state,
        // runtime, cgroup and BPF paths stay required (no "-").
        var readWrite = unit.Split('\n').Single(line => line.StartsWith("ReadWritePaths=", StringComparison.Ordinal))["ReadWritePaths=".Length..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(["/var/lib/ironshroud", "/run/ironshroud", "/sys/fs/cgroup", "/sys/fs/bpf", "-/etc/resolv.conf", "-/run/systemd/resolve", "-/run/NetworkManager"], readWrite);
        Assert.Contains(" /sys/fs/bpf ", unit, StringComparison.Ordinal); // BPF pins
        Assert.Contains("ProtectKernelTunables=no", unit, StringComparison.Ordinal); // it would mount /sys/fs/bpf read-only
        Assert.Contains("ReadOnlyPaths=-/proc/sys ", unit, StringComparison.Ordinal);
        Assert.Contains(" -/sys/kernel ", unit, StringComparison.Ordinal);
        Assert.Contains(" CAP_BPF CAP_PERFMON", unit, StringComparison.Ordinal);
        Assert.Contains("NoNewPrivileges=yes", unit, StringComparison.Ordinal);
        Assert.Contains("CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN", unit, StringComparison.Ordinal);
        Assert.Contains(" CAP_NET_BIND_SERVICE", unit, StringComparison.Ordinal); // Privacy Shield binds 127.0.0.1:53
        Assert.Contains("Environment=IRONSHROUD_SERVICE=1", unit, StringComparison.Ordinal);
        Assert.Equal("/usr/libexec/ironshroud/ironshroudd", SystemdUnit.ReadExecStart(unit));

        var spaced = SystemdUnit.Build("/opt/my app/ironshroudd", "/var/lib/ironshroud", "/run/ironshroud");
        Assert.Contains("ExecStart=\"/opt/my app/ironshroudd\"", spaced, StringComparison.Ordinal);
        Assert.Equal("/opt/my app/ironshroudd", SystemdUnit.ReadExecStart(spaced));
    }

    [Fact]
    public void UnitTreatsMissingOptionalResolverPathsAsNonFatal()
    {
        var unit = SystemdUnit.Build("/usr/libexec/ironshroud/ironshroudd", "/var/lib/ironshroud", "/run/ironshroud");
        var line = Assert.Single(unit.Split('\n'), line => line.StartsWith("ReadWritePaths=", StringComparison.Ordinal)).Trim();
        var paths = line["ReadWritePaths=".Length..].Split(' ');

        // Required for enforcement: an absent path must still fail the unit instead of silently starting sandboxed.
        foreach (var required in new[] { "/var/lib/ironshroud", "/run/ironshroud", "/sys/fs/cgroup", "/sys/fs/bpf" })
        {
            Assert.Contains(required, paths);
            Assert.DoesNotContain("-" + required, paths);
        }

        // Resolver integration is optional on a minimal image (no NetworkManager/resolved runtime dir).
        foreach (var optional in new[] { "-/etc/resolv.conf", "-/run/systemd/resolve", "-/run/NetworkManager" })
        {
            Assert.Contains(optional, paths);
        }
    }

    [Fact]
    public void SdNotifySendsReadyOverTheNotifySocket()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }

        using var temp = new TempDirectory();
        var path = Path.Combine(temp.Path, "notify.sock");
        using var server = new Socket(AddressFamily.Unix, SocketType.Dgram, ProtocolType.Unspecified);
        server.Bind(new UnixDomainSocketEndPoint(path));
        server.ReceiveTimeout = 2000;

        Assert.True(SdNotify.Send(SdNotify.Ready, path));
        var buffer = new byte[64];
        var received = server.Receive(buffer);
        Assert.Equal("READY=1\n", Encoding.UTF8.GetString(buffer, 0, received));

        Assert.False(SdNotify.Send(SdNotify.Ready, null));
        Assert.False(SdNotify.Send(SdNotify.Ready, Path.Combine(temp.Path, "missing.sock")));
        Assert.Equal("\0abstract", SdNotify.AbstractToPath("@abstract"));
    }

    [Fact]
    public void InstallerDryRunPrintsThePlanWithoutRootOrChanges()
    {
        using var temp = new TempDirectory();
        var options = Options(temp);
        var publish = Path.Combine(temp.Path, "publish");
        Directory.CreateDirectory(publish);
        var daemon = Path.Combine(publish, "ironshroudd");
        File.WriteAllText(daemon, "#!/bin/sh\n");
        var runner = new FakeRunner();
        var installer = new SystemdServiceInstaller(runner, options, () => false, () => 1000, _ => true);
        var output = new StringWriter();
        var error = new StringWriter();

        Assert.Equal(0, installer.Install(daemon, output, error, dryRun: true));

        Assert.Empty(runner.Calls);
        Assert.False(File.Exists(options.UnitPath));
        Assert.False(Directory.Exists(options.ImageDirectory));
        Assert.Contains("[dry-run]", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("Type=notify", output.ToString(), StringComparison.Ordinal);
        Assert.Contains($"ExecStart={options.DaemonPath}", output.ToString(), StringComparison.Ordinal);
        Assert.Equal(string.Empty, error.ToString());

        Assert.Equal(0, installer.Uninstall(output, error, dryRun: true));
        Assert.Empty(runner.Calls);
    }

    [Fact]
    public void InstallerRefusesWithoutRootAndWithoutExecutable()
    {
        using var temp = new TempDirectory();
        var options = Options(temp);
        var error = new StringWriter();
        var installer = new SystemdServiceInstaller(new FakeRunner(), options, () => false, () => null, _ => true);

        Assert.Equal(2, installer.Install(Path.Combine(temp.Path, "missing"), TextWriter.Null, error));
        Assert.Contains("not found", error.ToString(), StringComparison.Ordinal);

        var daemon = Path.Combine(temp.Path, "ironshroudd");
        File.WriteAllText(daemon, "x");
        Assert.Equal(5, installer.Install(daemon, TextWriter.Null, error));
        Assert.Contains("requires root", error.ToString(), StringComparison.Ordinal);
        Assert.Equal(5, installer.Uninstall(TextWriter.Null, error));
    }

    [Fact]
    public void InstallerAsksTheRunningDaemonForABpfHandOverBeforeTheUpgradeStop()
    {
        using var temp = new TempDirectory();
        var options = Options(temp);
        Directory.CreateDirectory(options.RunDirectory); // a daemon is running (systemd RuntimeDirectory)
        var publish = Path.Combine(temp.Path, "publish");
        Directory.CreateDirectory(Path.Combine(publish, "lib"));
        var daemon = Path.Combine(publish, "ironshroudd");
        File.WriteAllText(daemon, "#!/bin/sh\n");
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(daemon, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        }

        File.WriteAllText(Path.Combine(publish, "lib", "Ironshroud.Core.dll"), "dll");

        var activeChecks = 0;
        var runner = new FakeRunner()
            .On("stat -c", arguments => new ProcessResult(0, string.Join('\n', arguments.Skip(2).Select(path =>
                $"0 0 {(Directory.Exists(path) ? "41ed" : path.EndsWith("ironshroudd", StringComparison.Ordinal) ? "81ed" : "81a4")} {path}")), string.Empty))
            .On("systemctl is-active", _ => new ProcessResult(++activeChecks < 3 ? 0 : 3, activeChecks < 3 ? "deactivating\n" : "inactive\n", string.Empty))
            .On("systemctl enable --now", _ => new ProcessResult(0, string.Empty, string.Empty));
        var installer = new SystemdServiceInstaller(runner, options, () => true, () => 1000, _ => true);
        var output = new StringWriter();
        var error = new StringWriter();

        Assert.Equal(0, installer.Install(daemon, output, error));

        // docs/LINUX_EBPF.md §12: the one-shot marker tells a running daemon that this stop is an
        // upgrade, so it leaves its BPF programs attached for the new daemon (make-before-break).
        Assert.Equal("upgrade\n", File.ReadAllText(Path.Combine(options.RunDirectory, Ironshroud.Infrastructure.Linux.Systemd.SystemdStopIntent.MarkerFileName)));
        Assert.Contains("hand-over", output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void InstallerCopiesVerifiesWaitsForStopWritesUnitAndStarts()
    {
        using var temp = new TempDirectory();
        var options = Options(temp);
        var publish = Path.Combine(temp.Path, "publish");
        Directory.CreateDirectory(Path.Combine(publish, "lib"));
        var daemon = Path.Combine(publish, "ironshroudd");
        File.WriteAllText(daemon, "#!/bin/sh\n");
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(daemon, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        }

        File.WriteAllText(Path.Combine(publish, "lib", "Ironshroud.Core.dll"), "dll");

        var activeChecks = 0;
        var runner = new FakeRunner()
            .On("stat -c", arguments => new ProcessResult(0, string.Join('\n', arguments.Skip(2).Select(path =>
                $"0 0 {(Directory.Exists(path) ? "41ed" : path.EndsWith("ironshroudd", StringComparison.Ordinal) ? "81ed" : "81a4")} {path}")), string.Empty))
            .On("systemctl is-active", _ => new ProcessResult(++activeChecks < 3 ? 0 : 3, activeChecks < 3 ? "deactivating\n" : "inactive\n", string.Empty))
            .On("systemctl enable --now", _ => new ProcessResult(0, string.Empty, string.Empty));
        var installer = new SystemdServiceInstaller(runner, options, () => true, () => 1000, _ => true);
        var output = new StringWriter();
        var error = new StringWriter();

        Assert.Equal(0, installer.Install(daemon, output, error));

        Assert.Equal(string.Empty, error.ToString());
        Assert.True(File.Exists(options.DaemonPath));
        Assert.True(File.Exists(Path.Combine(options.ImageDirectory, "lib", "Ironshroud.Core.dll")));
        Assert.True(File.Exists(options.UnitPath));
        Assert.Equal(options.DaemonPath, SystemdUnit.ReadExecStart(File.ReadAllText(options.UnitPath)));
        Assert.Equal(3, activeChecks);
        Assert.Contains(runner.Calls, call => call.StartsWith("chown -R 0:0 ", StringComparison.Ordinal));
        Assert.Contains("systemctl stop ironshroudd.service", runner.Calls);
        Assert.Contains("systemctl daemon-reload", runner.Calls);
        Assert.Contains("systemctl enable --now ironshroudd.service", runner.Calls);
        Assert.Equal(1000u, new ProtectionSettingsStore(options.ProtectionSettingsPath).Load().AllowedUid);
        Assert.Contains("Installed and started ironshroudd.service from", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("uid 1000 (installing user), root and members of the ironshroud, sudo or wheel groups", output.ToString(), StringComparison.Ordinal);
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead, File.GetUnixFileMode(options.UnitPath));
        }

        // Uninstall removes the unit and the image, keeps the data directory.
        Assert.Equal(0, installer.Uninstall(output, error));
        Assert.False(File.Exists(options.UnitPath));
        Assert.False(Directory.Exists(options.ImageDirectory));
        Assert.True(Directory.Exists(options.MachineDataDirectory));
        Assert.Contains("systemctl disable --now ironshroudd.service", runner.Calls);
    }

    [Fact]
    public void InstallerRefusesANonRootImageAndAHashMismatch()
    {
        using var temp = new TempDirectory();
        var options = Options(temp);
        var publish = Path.Combine(temp.Path, "publish");
        Directory.CreateDirectory(publish);
        var daemon = Path.Combine(publish, "ironshroudd");
        File.WriteAllText(daemon, "#!/bin/sh\n");

        var runner = new FakeRunner().On("stat -c", arguments => new ProcessResult(0, string.Join('\n', arguments.Skip(2).Select(path =>
            $"1000 1000 {(Directory.Exists(path) ? "41ed" : "81ed")} {path}")), string.Empty));
        var error = new StringWriter();
        var installer = new SystemdServiceInstaller(runner, options, () => true, () => null, _ => true);

        Assert.Equal(3, installer.Install(daemon, TextWriter.Null, error));
        Assert.Contains("not root-owned", error.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Directory.GetFileSystemEntries(options.ImageRoot), entry => entry.Contains(".tmp", StringComparison.Ordinal));
    }

    [Fact]
    public void InstallerRefusesToReplaceWhileTheStopIsUnconfirmed()
    {
        using var temp = new TempDirectory();
        var options = Options(temp);
        var publish = Path.Combine(temp.Path, "publish");
        Directory.CreateDirectory(publish);
        var daemon = Path.Combine(publish, "ironshroudd");
        File.WriteAllText(daemon, "#!/bin/sh\n");

        // Upgrading an installed service whose stop never lands: the old image must survive.
        Directory.CreateDirectory(options.ImageDirectory);
        var oldDaemon = options.DaemonPath;
        File.WriteAllText(oldDaemon, "old");

        var runner = new FakeRunner()
            .On("stat -c", arguments => new ProcessResult(0, string.Join('\n', arguments.Skip(2).Select(path =>
                $"0 0 {(Directory.Exists(path) ? "41ed" : "81ed")} {path}")), string.Empty))
            .On("systemctl stop", _ => new ProcessResult(1, string.Empty, "Job for ironshroudd.service failed"))
            .On("systemctl is-active", "active\n", exitCode: 0);
        var error = new StringWriter();
        var installer = new SystemdServiceInstaller(runner, options, () => true, () => 1000, _ => true);

        Assert.Equal(8, installer.Install(daemon, TextWriter.Null, error));

        Assert.Contains("refusing to replace", error.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(oldDaemon));
        Assert.Equal("old", File.ReadAllText(oldDaemon));
        Assert.False(File.Exists(options.UnitPath));
        Assert.DoesNotContain(Directory.GetFileSystemEntries(options.ImageRoot), entry => entry.Contains(".tmp", StringComparison.Ordinal));
    }

    [Fact]
    public void InstallerRefusesAfterAStopTimeout()
    {
        using var temp = new TempDirectory();
        var options = Options(temp);
        var publish = Path.Combine(temp.Path, "publish");
        Directory.CreateDirectory(publish);
        var daemon = Path.Combine(publish, "ironshroudd");
        File.WriteAllText(daemon, "#!/bin/sh\n");
        Directory.CreateDirectory(options.ImageDirectory);
        var oldDaemon = options.DaemonPath;
        File.WriteAllText(oldDaemon, "old");

        var runner = new FakeRunner()
            .On("stat -c", arguments => new ProcessResult(0, string.Join('\n', arguments.Skip(2).Select(path =>
                $"0 0 {(Directory.Exists(path) ? "41ed" : "81ed")} {path}")), string.Empty))
            .On("systemctl is-active", "deactivating\n", exitCode: 0);
        var error = new StringWriter();
        var installer = new SystemdServiceInstaller(runner, options, () => true, () => 1000, _ => true);

        Assert.Equal(8, installer.Install(daemon, TextWriter.Null, error));
        Assert.Contains("still active", error.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.Equal("old", File.ReadAllText(oldDaemon));
        Assert.False(File.Exists(options.UnitPath));
    }

    [Fact]
    public void InstallerTreatsAnAbsentServiceAsStoppedAndInstalls()
    {
        using var temp = new TempDirectory();
        var options = Options(temp);
        var publish = Path.Combine(temp.Path, "publish");
        Directory.CreateDirectory(publish);
        var daemon = Path.Combine(publish, "ironshroudd");
        File.WriteAllText(daemon, "#!/bin/sh\n");

        var runner = new FakeRunner()
            .On("stat -c", arguments => new ProcessResult(0, string.Join('\n', arguments.Skip(2).Select(path =>
                $"0 0 {(Directory.Exists(path) ? "41ed" : "81ed")} {path}")), string.Empty))
            .On("systemctl stop", _ => new ProcessResult(5, "inactive\n", "Unit ironshroudd.service not loaded."))
            .On("systemctl is-active", "inactive\n", exitCode: 4)
            .On("systemctl enable --now", _ => new ProcessResult(0, string.Empty, string.Empty));
        var error = new StringWriter();
        var installer = new SystemdServiceInstaller(runner, options, () => true, () => 1000, _ => true);

        Assert.Equal(0, installer.Install(daemon, TextWriter.Null, error));

        Assert.Equal(string.Empty, error.ToString());
        Assert.True(File.Exists(options.DaemonPath));
        Assert.True(File.Exists(options.UnitPath));
    }

    [Fact]
    public void UninstallKeepsUnitImageAndRecoveryStateWhenTheStopIsUnconfirmed()
    {
        using var temp = new TempDirectory();
        var options = Options(temp);
        InstallFixture(options);
        var error = new StringWriter();
        var runner = new FakeRunner()
            .On("systemctl disable --now", _ => new ProcessResult(1, string.Empty, "Job for ironshroudd.service failed"))
            .On("systemctl is-active", "active\n", exitCode: 0);
        var installer = new SystemdServiceInstaller(runner, options, () => true, () => 1000, _ => true);

        Assert.Equal(8, installer.Uninstall(TextWriter.Null, error));

        Assert.Contains("keeping", error.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(options.UnitPath));
        Assert.True(Directory.Exists(options.ImageDirectory));
        Assert.DoesNotContain("systemctl daemon-reload", runner.Calls);
    }

    [Fact]
    public void UninstallKeepsStateWhenTheStopStateIsUnreadable()
    {
        using var temp = new TempDirectory();
        var options = Options(temp);
        InstallFixture(options);
        var error = new StringWriter();
        var runner = new FakeRunner()
            .On("systemctl disable --now", _ => new ProcessResult(1, string.Empty, "Job for ironshroudd.service failed"))
            .On("systemctl is-active", string.Empty, exitCode: 1);
        var installer = new SystemdServiceInstaller(runner, options, () => true, () => 1000, _ => true);

        Assert.Equal(8, installer.Uninstall(TextWriter.Null, error));
        Assert.Contains("could not be confirmed", error.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(options.UnitPath));
        Assert.True(Directory.Exists(options.ImageDirectory));
    }

    [Fact]
    public void UninstallOfAnAbsentServiceIsIdempotent()
    {
        using var temp = new TempDirectory();
        var options = Options(temp);
        var output = new StringWriter();
        var error = new StringWriter();
        var runner = new FakeRunner()
            .On("systemctl disable --now", _ => new ProcessResult(5, string.Empty, "Unit ironshroudd.service not loaded."))
            .On("systemctl is-active", "inactive\n", exitCode: 4);
        var installer = new SystemdServiceInstaller(runner, options, () => true, () => 1000, _ => true);

        Assert.Equal(0, installer.Uninstall(output, error));
        Assert.Equal(string.Empty, error.ToString());
        Assert.Contains("was not running", output.ToString(), StringComparison.Ordinal);
    }

    private static void InstallFixture(SystemdInstallerOptions options)
    {
        Directory.CreateDirectory(options.ImageDirectory);
        File.WriteAllText(options.DaemonPath, "installed");
        Directory.CreateDirectory(Path.GetDirectoryName(options.UnitPath)!);
        File.WriteAllText(options.UnitPath, "unit");
        Directory.CreateDirectory(options.MachineDataDirectory);
    }

    [Fact]
    public void DoctorReportsMissingInstallAndSkipsRootOnlyEnforcementCheck()
    {
        if (!OperatingSystem.IsLinux())
        {
            // Linux systemd/doctor paths; the class ships in the portable solution.
            return;
        }

        using var temp = new TempDirectory();
        var targets = new LinuxDoctorTargets(
            Path.Combine(temp.Path, "ironshroudd.service"),
            Path.Combine(temp.Path, "image"),
            Path.Combine(temp.Path, "data"),
            Path.Combine(temp.Path, "run", "ironshroud.sock"),
            Path.Combine(temp.Path, "data", "backup.json"),
            Path.Combine(temp.Path, "data", "protection.json"));
        var runner = new FakeRunner()
            .On("resolvectl dns", "Global:\nLink 2 (eno2): 192.168.70.1\n")
            .On("nmcli -t -g RUNNING general", "running\n")
            .On("nmcli -t -f NAME,UUID,DEVICE,TYPE connection show --active", "Wired:1111-2222:eno2:802-3-ethernet\n")
            .On("nmcli -t -g ipv4.dns,ipv4.ignore-auto-dns,ipv6.dns,ipv6.ignore-auto-dns connection show 1111-2222", "192.168.70.1\nno\n\nno\n")
            .On("nft --version", "nftables v1.0.9\n")
            .On("stat -c", string.Empty, exitCode: 1);
        var doctor = new LinuxDoctor(runner, targets, isRoot: false);

        var checks = doctor.Collect();
        var output = new StringWriter();
        doctor.Write(checks, json: false, output);

        Assert.Contains(checks, check => check.Name == "systemd unit" && check.Status == DoctorCheck.Warn);
        Assert.Contains(checks, check => check.Name == "protected image" && check.Status == DoctorCheck.Warn);
        Assert.Contains(checks, check => check.Name == "ironshroud.sock" && check.Status == DoctorCheck.Warn);
        Assert.Contains(checks, check => check.Name == "data directory" && check.Status == DoctorCheck.Skip);
        Assert.Contains(checks, check => check.Name == "dns backend" && check.Status == DoctorCheck.Pass && check.Detail.Contains("192.168.70.1", StringComparison.Ordinal));
        Assert.Contains(checks, check => check.Name == "privacy shield dns" && check.Status == DoctorCheck.Pass);
        Assert.Contains(checks, check => check.Name == "enforcement" && check.Status == DoctorCheck.Skip && check.Detail.Contains("v1.0.9", StringComparison.Ordinal));
        Assert.Contains("unprivileged; root-only checks skipped", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("problem(s).", output.ToString(), StringComparison.Ordinal);
    }

    private static SystemdInstallerOptions Options(TempDirectory temp) => new(
        Path.Combine(temp.Path, "etc", "systemd", "system", "ironshroudd.service"),
        Path.Combine(temp.Path, "usr", "libexec", "ironshroud"),
        Path.Combine(temp.Path, "var", "lib", "ironshroud"),
        Path.Combine(temp.Path, "run", "ironshroud"),
        Path.Combine(temp.Path, "var", "lib", "ironshroud", "privacy-shield-dns-backup.json"),
        Path.Combine(temp.Path, "var", "lib", "ironshroud", "protection.json"))
    {
        LogDirectory = Path.Combine(temp.Path, "var", "log", "ironshroud"),
    };
}
