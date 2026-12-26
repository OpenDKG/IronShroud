// SPDX-License-Identifier: GPL-3.0-or-later
using System.Text.Json;
using LockTier.Contracts;
using LockTier.Contracts.NetworkRecovery;
using LockTier.Core.Firewall;
using LockTier.Core.Protection;
using LockTier.Persistence;
using LockTier.Service;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

// Explicit administrator recovery when the service or desktop cannot run. Dry run unless --apply.
if (args.Length > 0 &&
    string.Equals(args[0], "--recover-network", StringComparison.OrdinalIgnoreCase))
{
    return NetworkRecoveryCommand.Run(args);
}

// Elevated helper mode: register or remove the service (Windows service / macOS launchd daemon),
// then exit. This runs once, from an elevation prompt started by the desktop app, and is the only
// path that needs administrator rights.
if (ServicePlatform.TryRunCommand(args, out var exitCode))
{
    return exitCode;
}

// The service owns machine-wide state. Harden it (Windows: ProgramData ACL and the protected
// service image; macOS: 0700/0600 modes of the machine data root) before anything reads settings
// or migrates data.
ServicePlatform.HardenMachineState();

LockTier.Persistence.LegacyDataMigration.Migrate();

ServiceInfo.MarkStarted();

var builder = Host.CreateApplicationBuilder(args);

ServicePlatform.ConfigureServices(builder);

builder.Services.AddSingleton<ConnectionSnapshotCache>();
builder.Services.AddSingleton(_ => new LockTier.Service.Hosting.Ipc.ClientActivity());
builder.Services.AddSingleton(_ => new HistoryStore(DatabasePaths.ResolveForCurrentProcess()));
builder.Services.AddSingleton(provider => new NetworkRecoveryController(
    provider.GetRequiredService<INetworkRecoveryDnsAdapter>(),
    provider.GetRequiredService<IOwnedRuleRecoveryAdapter>(),
    () => ProtectionWriteConsent.IsServiceHost,
    () => provider.GetRequiredService<ProtectionSettingsStore>().Load().Enabled,
    ServicePlatform.RecoverySnapshotPath,
    provider.GetRequiredService<HistoryStore>(),
    provider.GetRequiredService<ILogger<NetworkRecoveryController>>(),
    isLoopbackResolverExpected: () => provider.GetRequiredService<PrivacyShieldController>().IsEnabled));
builder.Services.AddHostedService<NetworkRecoveryWorker>();
builder.Services.AddSingleton<FirewallRuleCoordinator>();
builder.Services.AddSingleton(new ProtectionSettingsStore());
builder.Services.AddSingleton<ProtectionController>();
ServicePlatform.ConfigureAgentEnforcement(builder);
builder.Services.AddHostedService<ProtectionWorker>();
builder.Services.AddSingleton<PrivacyShieldSettingsStore>();
builder.Services.AddSingleton<McpPinStore>();
builder.Services.AddSingleton<LockTierGuardRelayClient>();
builder.Services.AddSingleton<LockTierGuardPushClient>();
builder.Services.AddSingleton<ThreatShareController>();
builder.Services.AddSingleton<PrivacyShieldController>();
builder.Services.AddHostedService<PrivacyShieldWorker>();
builder.Services.AddHostedService<ThreatShareWorker>();

builder.Services.AddSingleton<MonitoringWorker>();
builder.Services.AddHostedService(provider => provider.GetRequiredService<MonitoringWorker>());

builder.Services.AddSingleton<HistoryWriter>();
builder.Services.AddHostedService(provider => provider.GetRequiredService<HistoryWriter>());

builder.Services.AddHostedService<ThroughputRecorderWorker>();

builder.Services.AddSingleton<PipeServerWorker>();
builder.Services.AddHostedService(provider => provider.GetRequiredService<PipeServerWorker>());

// Establish the persisted consent before the first request can read the capabilities.
var initialProtectionSettings = new ProtectionSettingsStore().Load();
ProtectionWriteConsent.Set(initialProtectionSettings.Enabled);

// Ensure the background SYSTEM/root service honors both machine-wide service-offline-mode.json
// and the interactive desktop owner's Strict Offline Mode toggle (locktierguard-mode.json).
StrictOfflineGate.RegisterServiceOfflineCheck(() =>
{
    static bool TryReadFlag(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path) || MachineStateSecurity.IsReparsePointInPath(path))
        {
            return false;
        }

        try
        {
            var info = new FileInfo(path);
            if (info.Length <= 0 || info.Length > 8192)
            {
                return false;
            }

            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var doc = JsonDocument.Parse(stream);
            return doc.RootElement.ValueKind == JsonValueKind.Object &&
                   doc.RootElement.TryGetProperty("offlineMode", out var prop) &&
                   prop.ValueKind == JsonValueKind.True;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            // Fail closed if an existing offline-mode file is unreadable/corrupted.
            return true;
        }
    }

    var machineRoot = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "LockTier");
    var machineOfflinePath = Path.Combine(machineRoot, "service-offline-mode.json");
    if (TryReadFlag(machineOfflinePath))
    {
        return true;
    }

#if WINDOWS
    try
    {
        var sid = new ProtectionSettingsStore().Load().AllowedSid;
        if (!string.IsNullOrWhiteSpace(sid))
        {
            using var profileKey = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                $@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}", writable: false);
            var profileDir = profileKey?.GetValue("ProfileImagePath") as string;
            if (!string.IsNullOrWhiteSpace(profileDir) && Directory.Exists(profileDir))
            {
                var userModePath = Path.Combine(profileDir, "AppData", "Local", "LockTier", "locktierguard-mode.json");
                if (TryReadFlag(userModePath))
                {
                    return true;
                }
            }
        }
    }
    catch
    {
    }
#endif

    return false;
});

var host = builder.Build();
try
{
    await host.Services.GetRequiredService<HistoryStore>().InitializeAsync();
}
#pragma warning disable CA1031 // Eager initialization failure must not abort service startup; HistoryWriter/workers retry.
catch (Exception exception)
#pragma warning restore CA1031
{
    if (host.Services.GetService<ILoggerFactory>()?.CreateLogger("LockTier.Service") is { } startupLogger)
    {
        ProgramLog.EagerHistoryInitFailed(startupLogger, exception);
    }
}

await host.RunAsync();
return 0;

internal static class ProgramLog
{
    public static readonly Action<ILogger, Exception?> EagerHistoryInitFailed = LoggerMessage.Define(
        LogLevel.Warning,
        new EventId(1, "EagerHistoryInitFailed"),
        "Eager history database initialization failed; workers will retry.");
}
