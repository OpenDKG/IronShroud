// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;
using System.Security.Principal;
using Ironshroud.Contracts.NetworkRecovery;
using Ironshroud.Core.Firewall;
using Ironshroud.Contracts.Ipc;
using Ironshroud.Contracts.Monitoring;
using Ironshroud.Infrastructure.Windows.Dns;
using Ironshroud.Infrastructure.Windows.Firewall;
using Ironshroud.Infrastructure.Windows.IpHelper;
using Ironshroud.Infrastructure.Windows.Ipc;
using Ironshroud.Infrastructure.Windows.Network;
using Ironshroud.Service.Hosting.Dns;
using Ironshroud.Service.Hosting.Ipc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace Ironshroud.Service;

/// <summary>Windows wiring of the service (net10.0-windows target): unchanged behaviour.</summary>
internal static class ServicePlatform
{
    private const string ServiceProcessName = "Ironshroud.Service";

    public static bool TryRunCommand(string[] args, out int exitCode)
    {
        exitCode = 0;
        if (args.Length > 0 &&
            string.Equals(args[0], "--install-service", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var enableShield = args.Skip(1).Any(arg =>
                    string.Equals(arg, "--enable-shield", StringComparison.OrdinalIgnoreCase));
                var enablePrivacy = args.Skip(1).Any(arg =>
                    string.Equals(arg, "--enable-privacy", StringComparison.OrdinalIgnoreCase));
                exitCode = ServiceInstaller.Install(
                    ReadOption(args, "--allowed-sid"),
                    enableShield,
                    enablePrivacy);
            }
            catch (Exception exception)
            {
                WriteInstallFailure(exception);
                exitCode = 8;
            }

            return true;
        }

        if (args.Length > 0 &&
            string.Equals(args[0], "--uninstall-service", StringComparison.OrdinalIgnoreCase))
        {
            var removeData = args.Skip(1).Any(arg =>
                string.Equals(arg, "--remove-data", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(arg, "--purge-data", StringComparison.OrdinalIgnoreCase));
            exitCode = ServiceInstaller.Uninstall(removeData);
            return true;
        }

        return false;
    }

    /// <summary>
    /// The service owns machine-wide state. Harden ProgramData and make sure the registered image
    /// is the protected copy before anything reads settings or migrates data.
    /// </summary>
    public static void HardenMachineState()
    {
        if (MachineStateSecurity.IsRunningAsSystem())
        {
            MachineStateSecurity.HardenProgramData();
            ServiceImageProtection.EnsureProtectedImage();
        }
    }

    /// <summary>Machine-wide location written by the elevated service and the recovery command.</summary>
    public static string RecoverySnapshotPath => NetworkRecoverySnapshotStore.DefaultPath;

    /// <summary>
    /// After a snapshot lands in the machine-wide location, re-assert the directory ACLs
    /// (upstream v0.12.0: <c>MachineStateSecurity.HardenProgramData()</c> on capture).
    /// </summary>
    public static void HardenRecoverySnapshotLocation() => MachineStateSecurity.HardenProgramData();

    public static IPrivacyDnsPlatform CreateDefaultPrivacyDnsPlatform() =>
        new WindowsPrivacyDnsPlatform(
            PrivacyDnsFailSafe.RestoreIfNeeded,
            MachineStateSecurity.IsRunningAsSystem,
            alias => PrivacyDnsFailSafe.EnsureAdapterPointed(alias),
            () => PrivacyDnsFailSafe.LastError);

    public static void ConfigureServices(HostApplicationBuilder builder)
    {
        builder.Services.AddWindowsService(options => options.ServiceName = ServiceInfo.ServiceName);

        builder.Services.AddSingleton<IConnectionSnapshotSource>(_ => new IpHelperConnectionSource());
        builder.Services.AddSingleton<WindowsFirewallPolicyAdapter>();
        builder.Services.AddSingleton<IFirewallPolicyAdapter>(provider => provider.GetRequiredService<WindowsFirewallPolicyAdapter>());
        builder.Services.AddSingleton<IOwnedRuleRecoveryAdapter>(provider => provider.GetRequiredService<WindowsFirewallPolicyAdapter>());
        builder.Services.AddSingleton<INetworkRecoveryDnsAdapter, WindowsDnsRecoveryAdapter>();
        builder.Services.AddSingleton<IPrivacyDnsPlatform>(_ => CreateDefaultPrivacyDnsPlatform());
        builder.Services.AddSingleton<IIpcTransport>(_ => new NamedPipeIpcTransport(IpcPipe.Name, ServiceInfo.ResolveAllowedSid));
    }

    /// <summary>
    /// Agent enforcement (#322 controller and receipts, #323 E4 scoped agent firewall enforcer):
    /// the registrations upstream makes in Program.cs, unchanged. They sit behind the platform
    /// seam because the macOS/Linux daemon does not register them (see ServicePlatform.Unix).
    /// </summary>
    public static void ConfigureAgentEnforcement(HostApplicationBuilder builder)
    {
        builder.Services.AddSingleton<EnforcementController>();
        builder.Services.AddSingleton(provider => new AgentFirewallEnforcer(
            provider.GetRequiredService<FirewallRuleCoordinator>(),
            provider.GetRequiredService<EnforcementController>().ReceiptJournal));

        // Upstream v0.54 F-19 part B: WMI process-start audit (registered in Program.cs upstream).
        builder.Services.AddHostedService<ProcessSpawnAuditWorker>();
    }

    // --- NetworkRecoveryCommand platform hooks (offline administrator recovery) ---

    private const uint AttachParentProcess = 0xFFFFFFFF;

    /// <summary>Attaches the console of the parent process so a WinExe can print its plan.</summary>
    public static void AttachParentConsole() => _ = AttachConsole(AttachParentProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AttachConsole(uint processId);

    public static bool IsAdministrator() => ServiceInstaller.IsAdministrator();

    public static bool IsServiceProcessRunning()
    {
        var runningProcesses = System.Diagnostics.Process.GetProcessesByName(ServiceProcessName);
        try
        {
            return runningProcesses.Any(process => process.Id != Environment.ProcessId);
        }
        finally
        {
            foreach (var process in runningProcesses)
            {
                process.Dispose();
            }
        }
    }

    public static (INetworkRecoveryDnsAdapter Dns, IOwnedRuleRecoveryAdapter Firewall, IDisposable? Owner) CreateRecoveryAdapters()
    {
        var firewall = new WindowsFirewallPolicyAdapter();
        return (new WindowsDnsRecoveryAdapter(), firewall, firewall);
    }

    public static string CurrentActor()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return identity.Name ?? "administrator";
        }
        catch (Exception exception) when (exception is InvalidOperationException or UnauthorizedAccessException)
        {
            return "administrator";
        }
    }

    private static string? ReadOption(string[] arguments, string name)
    {
        for (var index = 0; index < arguments.Length - 1; index++)
        {
            if (string.Equals(arguments[index], name, StringComparison.OrdinalIgnoreCase))
            {
                return arguments[index + 1];
            }
        }

        return null;
    }

    private static void WriteInstallFailure(Exception exception)
    {
        try
        {
            // S14: Never write elevated install diagnostics to shared %TEMP% (symlink/pre-plant risk).
            var programDataLogs = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Ironshroud",
                "logs");
            Directory.CreateDirectory(programDataLogs);
            var path = Path.Combine(programDataLogs, "ironshroud-service-install-error.log");
            File.WriteAllText(path, $"{DateTimeOffset.UtcNow:O}{Environment.NewLine}{exception}");
        }
        catch (Exception writeFailure) when (writeFailure is IOException or UnauthorizedAccessException)
        {
        }
    }
}
