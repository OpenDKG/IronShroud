// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text.Json;
using LockTier.Contracts.Privacy;
using LockTier.Contracts.Protection;
using LockTier.Core.Protection;
using LockTier.Infrastructure.Windows.Ipc;
using LockTier.Service.Hosting.Dns;

namespace LockTier.Service;

/// <summary>
/// Registers the worker as a Windows service so it can create machine-wide firewall rules.
/// This is the only elevation point in the product: the app asks for it once, with UAC, and the
/// service then runs as LocalSystem. The service image is copied out of the user profile into
/// Program Files with an administrator-only ACL, because a LocalSystem service that any
/// medium-integrity process can replace is a privilege-escalation path.
/// </summary>
internal static class ServiceInstaller
{
    public static int Install(string? allowedSid, bool enableShield = false, bool enablePrivacy = false)
    {
        if (!IsAdministrator())
        {
            Console.Error.WriteLine("LockTier Shield setup requires administrator rights.");
            return 5;
        }

        // Harden ProgramData before writing the allowed SID, so a planted directory or a
        // pre-created protection.json.tmp cannot decide who may connect to the pipe.
        MachineStateSecurity.HardenProgramData();

        var store = new ProtectionSettingsStore();
        string? elevatedSid;
        using (var identity = WindowsIdentity.GetCurrent())
        {
            elevatedSid = identity.User?.Value;
        }

        var decision = ResolveAllowedSid(
            allowedSid,
            elevatedSid,
            string.IsNullOrWhiteSpace(allowedSid) ? InteractiveConsoleUserSid() : null);
        if (decision.Error is not null)
        {
            Console.Error.WriteLine(decision.Error);
            ServiceInstallLog.Write($"install failed: {decision.Error}");
            return 2;
        }

        var sid = decision.Sid;
        ServiceInstallLog.Write($"install: pipe client bound to sid={sid ?? "(none)"} source={decision.Source}");
        if (decision.Warning is not null)
        {
            Console.Error.WriteLine(decision.Warning);
            ServiceInstallLog.Write($"install warning: {decision.Warning}");
        }

        if (!string.IsNullOrWhiteSpace(sid) || enableShield)
        {
            var current = store.Load();
            // H19: Preserve an existing pipe owner SID on reinstall unless an explicit --allow-sid
            // override was passed by the caller, so running setup under another admin does not
            // silently lock out the original desktop owner.
            var effectiveSid = !string.IsNullOrWhiteSpace(allowedSid)
                ? sid
                : (!string.IsNullOrWhiteSpace(current.AllowedSid) ? current.AllowedSid : sid);
            var updated = current with
            {
                AllowedSid = effectiveSid,
                Enabled = enableShield || current.Enabled,
            };
            if (!store.Save(updated))
            {
                Console.Error.WriteLine("The shield settings could not be written to ProgramData.");
                return 6;
            }
        }

        // Stop & disable any legacy Axiom/Ironshroud/Netpetra Windows service or orphaned process
        // BEFORE reading/migrating settings or starting LockTier so port 53 is released cleanly.
        StopAndDisableLegacyAxiomService();

        if (enablePrivacy)
        {
            // Always target machine-wide ProgramData\LockTier\privacy-shield.json (where LocalSystem
            // LockTier.Service reads its configuration), because ServiceInstaller runs interactively
            // (UserInteractive == true) and the default constructor would otherwise resolve LocalAppData.
            var machinePrivacyPath = Path.Combine(
                LockTier.Contracts.LockTierPaths.MachineDataDirectory,
                "privacy-shield.json");
            TryMigrateLegacyPrivacyConfig(machinePrivacyPath);
            var privacyStore = new PrivacyShieldSettingsStore(machinePrivacyPath);
            // H19: Never overwrite an existing hardened Privacy Shield configuration on reinstall/upgrade.
            // Merge/preserve custom blockedDomains, upstreamDns, DoH, and adapter settings instead.
            var hasExistingPrivacy = File.Exists(privacyStore.SettingsPath);
            var existingPrivacy = hasExistingPrivacy ? privacyStore.Load() : null;
            var privacySettings = existingPrivacy is not null
                ? existingPrivacy with
                {
                    Enabled = true,
                    Categories = existingPrivacy.Categories == PrivacyCategory.None
                        ? PrivacyShieldCategories.ForProfile(existingPrivacy.Profile) | PrivacyCategory.Custom
                        : existingPrivacy.Categories,
                }
                : new PrivacyShieldSettings
                {
                    Enabled = true,
                    Profile = PrivacyShieldProfile.Strict,
                    Categories = PrivacyShieldCategories.ForProfile(PrivacyShieldProfile.Strict)
                                 | PrivacyCategory.Custom,
                    Port = 53,
                    UpstreamDns = PrivacyShieldPolicy.DefaultDohUpstream,
                    EncryptDnsViaDoh = true,
                    EnabledSourceIds = PrivacyShieldSourceCatalog.All.Select(s => s.Id).ToArray(),
                    LogQueries = false,
                    AutoPointAdapterDns = true,
                    AutoUpdateSources = true,
                    AutoUpdateIntervalHours = 24,
                };
            if (!privacyStore.Save(privacySettings))
            {
                ServiceInstallLog.Write("install warning: could not persist Privacy Shield settings in ProgramData");
            }
            else
            {
                ServiceInstallLog.Write(hasExistingPrivacy
                    ? "install: preserved existing Privacy Shield configuration in ProgramData"
                    : "install: pre-seeded Privacy Shield Strict defaults in ProgramData");
            }
        }

        var source = Environment.ProcessPath
                     ?? Path.Combine(AppContext.BaseDirectory, "LockTier.Service.exe");
        var target = MachineStateSecurity.ServiceImagePath;

        WriteTrustedClientHashes(Path.GetDirectoryName(source), target);

        try
        {
            ServiceInstallLog.Write($"install: source={source} target={target} sid={sid}");

            // A crashed service is restarted by its own recovery actions, which re-map the image
            // before the copy can replace it. Clear them first; they are re-applied below.
            ClearRecoveryActions();
            StopExisting(TimeSpan.FromSeconds(45));
            MachineStateSecurity.EnsureDirectory(MachineStateSecurity.ServiceDirectory, usersMayRead: false);
            if (!string.Equals(source, target, StringComparison.OrdinalIgnoreCase))
            {
                CopyWithRetry(source, target);
                CopySiblingNativeDlls(source, MachineStateSecurity.ServiceDirectory);
            }

            MachineStateSecurity.EnsureFile(target, usersMayRead: false);
            if (!FilesMatch(source, target))
            {
                Console.Error.WriteLine("The protected service copy does not match the installer image.");
                ServiceInstallLog.Write(
                    "install failed: service image does not match after copy " +
                    $"(source {Describe(source)}, target {Describe(target)})");
                return 7;
            }

            ServiceInstallLog.Write("install: service image replaced and verified");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"The service image could not be protected: {exception.Message}");
            ServiceInstallLog.Write($"install failed: {exception.GetType().Name}: {exception.Message}");
            return 7;
        }

        var create = RunSc(
            $"create {ServiceInfo.ServiceName} binPath= \"\\\"{target}\\\"\" start= auto " +
            $"DisplayName= \"LockTier Service\"");

        if (create is not 0 and not 1073)
        {
            // 1073 = service already exists; keep going so install is idempotent.
            Console.Error.WriteLine($"sc create failed with exit code {create}.");
            ServiceInstallLog.Write($"install failed: sc create returned {create}");
            return create;
        }

        // Existing installs keep their old binPath after sc create returns 1073.
        _ = RunSc($"config {ServiceInfo.ServiceName} binPath= \"\\\"{target}\\\"\"");
        _ = RunSc($"description {ServiceInfo.ServiceName} \"LockTier - Free Open-Source Network & AI Agent Security\"");
        _ = RunSc($"failure {ServiceInfo.ServiceName} reset= 86400 actions= restart/1000/restart/2000/restart/5000");
        _ = RunSc($"failureflag {ServiceInfo.ServiceName} 1");
        ConfigureProtectedBundleExtraction();
        var start = RunSc($"start {ServiceInfo.ServiceName}");
        if (start is 2 or 1053)
        {
            Thread.Sleep(1500);
            start = RunSc($"start {ServiceInfo.ServiceName}");
        }

        // 1056 = already running. On fresh machines a cold single-file service extraction can
        // take slightly longer than sc.exe's initial start wait while SCM still finishes starting it.
        if (start == 1056)
        {
            return 0;
        }

        if (start is 0 or 1053 && WaitForServiceRunning(TimeSpan.FromSeconds(35)))
        {
            return 0;
        }

        return start;
    }

    private static bool WaitForServiceRunning(TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                using var controller = new ServiceController(ServiceInfo.ServiceName);
                controller.Refresh();
                if (controller.Status == ServiceControllerStatus.Running)
                {
                    return true;
                }
            }
            catch (InvalidOperationException)
            {
                return false;
            }
            catch (System.ComponentModel.Win32Exception)
            {
            }

            Thread.Sleep(500);
        }

        return false;
    }

    public static int Uninstall(bool removeData = false)
    {
        if (!IsAdministrator())
        {
            Console.Error.WriteLine("LockTier Shield removal requires administrator rights.");
            return 5;
        }

        StopExisting(TimeSpan.FromSeconds(30));
        ClearRecoveryActions();

        var cleanupFailed = false;
        try
        {
            using var firewall = new Infrastructure.Windows.Firewall.WindowsFirewallPolicyAdapter();
            var ownedRules = firewall.ListOwnedRulesAsync(CancellationToken.None).GetAwaiter().GetResult();
            foreach (var rule in ownedRules)
            {
                try
                {
                    var removed = firewall
                        .RemoveCapturedOwnedRuleAsync(rule.ManagedRuleId, rule.Spec.Direction, CancellationToken.None)
                        .GetAwaiter()
                        .GetResult();
                    if (!removed.Success)
                    {
                        cleanupFailed = true;
                        ServiceInstallLog.Write($"uninstall: could not remove firewall rule {rule.OsRuleName}: {removed.ErrorMessage}");
                    }
                }
                catch (Exception exception)
                {
                    cleanupFailed = true;
                    ServiceInstallLog.Write($"uninstall: failed removing firewall rule {rule.OsRuleName}: {exception.Message}");
                }
            }
        }
        catch (Exception exception)
        {
            cleanupFailed = true;
            ServiceInstallLog.Write($"uninstall: firewall rule cleanup failed: {exception.Message}");
        }

        try
        {
            _ = PrivacyDnsFailSafe.RestoreIfNeeded();
        }
        catch (Exception exception)
        {
            ServiceInstallLog.Write($"uninstall: DNS restore check failed: {exception.Message}");
        }

        var result = RunSc($"delete {ServiceInfo.ServiceName}");
        var serviceRemoved = result is 0 or 1060;

        try
        {
            if (Directory.Exists(MachineStateSecurity.ServiceDirectory) &&
                !MachineStateSecurity.IsReparsePointInPath(MachineStateSecurity.ServiceDirectory))
            {
                DeleteUnlockedEntries(MachineStateSecurity.ServiceDirectory);
                if (Directory.Exists(MachineStateSecurity.ServiceDirectory))
                {
                    Directory.Delete(MachineStateSecurity.ServiceDirectory, recursive: true);
                }
            }

            var parentDir = Path.GetDirectoryName(MachineStateSecurity.ServiceDirectory);
            if (!string.IsNullOrWhiteSpace(parentDir) &&
                Directory.Exists(parentDir) &&
                !MachineStateSecurity.IsReparsePointInPath(parentDir) &&
                !Directory.EnumerateFileSystemEntries(parentDir).Any())
            {
                Directory.Delete(parentDir);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            ServiceInstallLog.Write($"uninstall: could not delete service directory immediately ({exception.Message})");
            if (Directory.Exists(MachineStateSecurity.ServiceDirectory) &&
                !ScheduleDirectoryCleanupOnReboot(MachineStateSecurity.ServiceDirectory))
            {
                cleanupFailed = true;
                ServiceInstallLog.Write("uninstall: could not schedule delayed cleanup for locked service directory");
            }
        }

        if (removeData)
        {
            try
            {
                if (Directory.Exists(MachineStateSecurity.ProgramDataDirectory) &&
                    !MachineStateSecurity.IsReparsePointInPath(MachineStateSecurity.ProgramDataDirectory))
                {
                    Directory.Delete(MachineStateSecurity.ProgramDataDirectory, recursive: true);
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                cleanupFailed = true;
                ServiceInstallLog.Write($"uninstall: could not delete ProgramData directory: {exception.Message}");
            }
        }

        if (!serviceRemoved)
        {
            return result;
        }

        return cleanupFailed ? 9 : 0;
    }

    /// <summary>
    /// Chooses the one SID the service pipe accepts. The non-elevated caller passes its own SID with
    /// <c>--allowed-sid</c>, because with over-the-shoulder UAC the elevated token belongs to the
    /// approving administrator, not to the desktop user. Without it, the elevated identity is used
    /// as before, but never silently when it differs from the interactive console user.
    /// </summary>
    internal static AllowedSidDecision ResolveAllowedSid(
        string? requestedSid,
        string? elevatedSid,
        string? interactiveSid,
        Func<string, SidNameUse?>? lookup = null)
    {
        var requested = requestedSid?.Trim();
        if (!string.IsNullOrEmpty(requested))
        {
            if (AccountSid.IsUser(requested, lookup ?? AccountSid.Lookup))
            {
                return new AllowedSidDecision(requested, "caller", null, null);
            }

            // On Entra ID / Microsoft Account / offline domain PCs, LookupAccountSidW can fail
            // even for the currently authenticated elevated user. If Windows already authenticated
            // this exact SID as the elevated caller, accept it rather than aborting with exit code 2.
            if (AccountSid.IsWellFormed(requested) &&
                !string.IsNullOrWhiteSpace(elevatedSid) &&
                string.Equals(requested, elevatedSid.Trim(), StringComparison.OrdinalIgnoreCase))
            {
                return new AllowedSidDecision(
                    requested,
                    "caller-elevated-match",
                    $"LookupAccountSid could not resolve '{requested}', but it matches the authenticated elevated account.",
                    null);
            }

            return new AllowedSidDecision(
                null,
                "caller",
                null,
                $"--allowed-sid '{requested}' is not the SID of a user account that Windows can resolve.");
        }

        var interactive = interactiveSid?.Trim();
        var warning = !string.IsNullOrEmpty(elevatedSid) && !string.IsNullOrEmpty(interactive) &&
                      !string.Equals(elevatedSid, interactive, StringComparison.OrdinalIgnoreCase)
            ? $"No --allowed-sid was passed, so the service pipe is bound to the elevated account {elevatedSid}, " +
              $"not the interactive user {interactive}. That user's desktop app cannot connect until setup is " +
              "re-run from their account or with --allowed-sid."
            : null;
        return new AllowedSidDecision(elevatedSid, "elevated-fallback", warning, null);
    }

    private static string? InteractiveConsoleUserSid()
    {
        var session = WTSGetActiveConsoleSessionId();
        if (session == uint.MaxValue)
        {
            return null;
        }

        var user = QuerySessionString(session, WtsUserName);
        if (string.IsNullOrEmpty(user))
        {
            return null;
        }

        try
        {
            var domain = QuerySessionString(session, WtsDomainName);
            var account = string.IsNullOrEmpty(domain) ? new NTAccount(user) : new NTAccount(domain, user);
            return account.Translate(typeof(SecurityIdentifier)).Value;
        }
        catch (Exception exception) when (exception is IdentityNotMappedException or SystemException)
        {
            return null;
        }
    }

    private static string? QuerySessionString(uint session, int infoClass)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, session, infoClass, out var buffer, out _))
        {
            return null;
        }

        try
        {
            return Marshal.PtrToStringUni(buffer);
        }
        finally
        {
            WTSFreeMemory(buffer);
        }
    }

    public static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    internal static bool FilesMatch(string left, string right)
    {
        try
        {
            return string.Equals(Hash(left), Hash(right), StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    internal static int RunSc(string arguments)
    {
        using var process = Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "sc.exe"),
            Arguments = arguments,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        });

        if (process is null)
        {
            ServiceInstallLog.Write($"sc {arguments}: process did not start");
            return 1;
        }

        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();

        if (!process.WaitForExit(30_000))
        {
            // Reading ExitCode on a live process throws; report the timeout instead of crashing the
            // elevated installer with an unhandled exception.
            ServiceInstallLog.Write($"sc {arguments}: did not finish within 30 s");
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (Exception exception) when (exception is InvalidOperationException or System.ComponentModel.Win32Exception)
            {
            }

            return 1460;
        }

        _ = stdout.Wait(500);
        _ = stderr.Wait(500);

        if (process.ExitCode != 0)
        {
            ServiceInstallLog.Write($"sc {arguments}: exit {process.ExitCode}");
        }

        return process.ExitCode;
    }

    private static void StopExisting(TimeSpan timeout)
    {
        try
        {
            using var controller = new ServiceController(ServiceInfo.ServiceName);
            controller.Refresh();
            if (controller.Status == ServiceControllerStatus.Stopped)
            {
                ServiceInstallLog.Write("stop: existing service already stopped");
                return;
            }

            ServiceInstallLog.Write($"stop: existing service is {controller.Status}");
            if (controller.Status != ServiceControllerStatus.StopPending)
            {
                controller.Stop();
            }

            controller.WaitForStatus(ServiceControllerStatus.Stopped, timeout);
            ServiceInstallLog.Write("stop: existing service stopped");
        }
        catch (InvalidOperationException)
        {
            // Not installed yet.
            ServiceInstallLog.Write("stop: no existing service");
        }
        catch (System.ServiceProcess.TimeoutException)
        {
            Console.Error.WriteLine("The existing LockTier service did not stop in time.");
            ServiceInstallLog.Write($"stop: existing service still {SafeStatus()} after {timeout.TotalSeconds:0} s");
        }
    }

    /// <summary>
    /// Recovery actions restart a crashed service within seconds, which keeps the image mapped and
    /// makes the upgrade copy fail. Clear them for the duration of the install (issue #367); the
    /// failure actions are written again once the new image is in place.
    /// </summary>
    private static void ClearRecoveryActions()
    {
        var result = RunSc($"failure {ServiceInfo.ServiceName} reset= 0 actions= \"\"");
        if (result is not (0 or 1060))
        {
            // 1060 = no such service, which is normal on a first install.
            ServiceInstallLog.Write($"recovery: could not clear failure actions (sc exit {result})");
        }
    }

    private static string SafeStatus()
    {
        try
        {
            using var controller = new ServiceController(ServiceInfo.ServiceName);
            controller.Refresh();
            return controller.Status.ToString();
        }
        catch (Exception exception) when (exception is InvalidOperationException or UnauthorizedAccessException)
        {
            return "unknown";
        }
    }

    private static void CopyWithRetry(string source, string target)
    {
        const int attempts = 30;
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                File.Copy(source, target, overwrite: true);
                if (attempt > 1)
                {
                    ServiceInstallLog.Write($"copy: succeeded on attempt {attempt}");
                }

                return;
            }
            catch (IOException exception) when (attempt < attempts)
            {
                // The stopped image can stay mapped for a moment, especially after a crash loop.
                if (attempt is 1 or 10 or 20)
                {
                    ServiceInstallLog.Write($"copy: attempt {attempt} blocked ({exception.Message}); retrying");
                }

                Thread.Sleep(TimeSpan.FromSeconds(1));
            }
            catch (IOException exception)
            {
                ServiceInstallLog.Write($"copy: failed after {attempts} attempts ({exception.Message})");
                throw;
            }
        }
    }

    private static string Describe(string path)
    {
        try
        {
            var info = new FileInfo(path);
            return info.Exists
                ? $"{info.Length} B, {Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)))[..12]}"
                : "missing";
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return "unreadable";
        }
    }

    private static string Hash(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream));
    }

    private static void DeleteUnlockedEntries(string directory)
    {
        foreach (var file in Directory.EnumerateFiles(directory))
        {
            try
            {
                File.Delete(file);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }
        }

        foreach (var subDirectory in Directory.EnumerateDirectories(directory))
        {
            if (MachineStateSecurity.IsReparsePointInPath(subDirectory))
            {
                continue;
            }

            DeleteUnlockedEntries(subDirectory);
            try
            {
                if (!Directory.EnumerateFileSystemEntries(subDirectory).Any())
                {
                    Directory.Delete(subDirectory);
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    private static bool ScheduleDirectoryCleanupOnReboot(string directory)
    {
        try
        {
            var allScheduled = true;
            foreach (var file in Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories))
            {
                if (!MoveFileEx(file, null, MoveFileDelayUntilReboot))
                {
                    allScheduled = false;
                }
            }

            foreach (var subDirectory in Directory.EnumerateDirectories(directory, "*", SearchOption.AllDirectories)
                         .OrderByDescending(path => path.Length))
            {
                if (!MoveFileEx(subDirectory, null, MoveFileDelayUntilReboot))
                {
                    allScheduled = false;
                }
            }

            if (!MoveFileEx(directory, null, MoveFileDelayUntilReboot))
            {
                allScheduled = false;
            }

            if (allScheduled)
            {
                ServiceInstallLog.Write($"uninstall: scheduled delayed removal of '{directory}' on reboot");
            }

            return allScheduled;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static void WriteTrustedClientHashes(string? sourceDirectory, string serviceTargetPath)
    {
        try
        {
            var hashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var candidates = new[]
            {
                "LockTier.Desktop.exe",
                "LockTier.Desktop.Avalonia.Windows.exe",
                "LockTier.McpGuard.exe",
                "LockTier.Service.exe",
            };

            if (!string.IsNullOrWhiteSpace(sourceDirectory) && Directory.Exists(sourceDirectory))
            {
                foreach (var name in candidates)
                {
                    var fullPath = Path.Combine(sourceDirectory, name);
                    if (File.Exists(fullPath))
                    {
                        using var stream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                        hashes[name] = Convert.ToHexString(SHA256.HashData(stream));
                        if (WindowsPipeCaller.TryGetFilePinningFingerprint(fullPath) is { Length: > 0 } pin)
                        {
                            hashes[name + "#pin"] = pin;
                        }
                    }
                }
            }

            if (File.Exists(serviceTargetPath))
            {
                using var stream = new FileStream(serviceTargetPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                hashes["LockTier.Service.exe"] = Convert.ToHexString(SHA256.HashData(stream));
                if (WindowsPipeCaller.TryGetFilePinningFingerprint(serviceTargetPath) is { Length: > 0 } targetPin)
                {
                    hashes["LockTier.Service.exe#pin"] = targetPin;
                }
            }

            if (hashes.Count == 0)
            {
                return;
            }

            var manifestPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "LockTier",
                "trusted-clients.json");
            var tempPath = manifestPath + ".tmp-" + Guid.NewGuid().ToString("N");
            File.WriteAllText(tempPath, JsonSerializer.Serialize(hashes));
            MachineStateSecurity.EnsureFile(tempPath, usersMayRead: false);
            File.Move(tempPath, manifestPath, overwrite: true);
            MachineStateSecurity.EnsureFile(manifestPath, usersMayRead: false);
            ServiceInstallLog.Write($"install: pinned {hashes.Count} trusted client SHA-256 hash(es) in ProgramData");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            ServiceInstallLog.Write($"install warning: could not write trusted-clients.json: {exception.Message}");
        }
    }

    /// <summary>
    /// K59: Pin DOTNET_BUNDLE_EXTRACT_BASE_DIR for the Windows LocalSystem service to a hardened
    /// SYSTEM+Administrators-only directory under ProgramData so single-file native DLL extraction
    /// (such as e_sqlite3.dll) never uses world-writable C:\Windows\Temp\.net\.
    /// </summary>
    private static void ConfigureProtectedBundleExtraction()
    {
        try
        {
            var extractDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "LockTier",
                "bundle-extract");
            MachineStateSecurity.EnsureDirectory(extractDir, usersMayRead: false);

            var serviceKeyPath = $@"SYSTEM\CurrentControlSet\Services\{ServiceInfo.ServiceName}";
            using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(serviceKeyPath, writable: true);
            if (key is null)
            {
                return;
            }

            var existing = key.GetValue("Environment") as string[] ?? [];
            var updated = new List<string>(existing.Length + 1);
            foreach (var entry in existing)
            {
                if (!string.IsNullOrWhiteSpace(entry) &&
                    !entry.StartsWith("DOTNET_BUNDLE_EXTRACT_BASE_DIR=", StringComparison.OrdinalIgnoreCase))
                {
                    updated.Add(entry);
                }
            }

            updated.Add($"DOTNET_BUNDLE_EXTRACT_BASE_DIR={extractDir}");
            key.SetValue("Environment", updated.ToArray(), Microsoft.Win32.RegistryValueKind.MultiString);
            ServiceInstallLog.Write($"install: pinned DOTNET_BUNDLE_EXTRACT_BASE_DIR={extractDir}");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            ServiceInstallLog.Write($"install warning: could not pin DOTNET_BUNDLE_EXTRACT_BASE_DIR: {exception.Message}");
        }
    }

    private static readonly string[] AllowedSiblingNativeDlls = ["e_sqlite3.dll"];

    // SHA-256 hashes of the official SQLitePCLRaw.lib.e_sqlite3 2.1.13 native libraries for the
    // supported Windows architectures. The source directory is normally the user-writable
    // %LOCALAPPDATA%\Programs\LockTier install folder, so matching the file name alone is not
    // enough: a same-user process can swap e_sqlite3.dll before elevation and have it copied into
    // the SYSTEM-owned service directory. Only the authenticated upstream binaries are copied.
    private static readonly string[] AllowedSiblingNativeDllSha256 =
    [
        "B7385D722C83FB52142A00477A726723745916D22A555711EE89834C1111FB2E", // win-x64
        "4177542756BD94F75B55FB74367E0CF34E66A88FFAF95755489AF14C6CA2F792", // win-arm64
        "D13EB819D1353D98C684C88672868BBFCC6A52EB5987BDF2557EC02FABCE4EA7", // win-x86
    ];

    private static bool HasAllowedSiblingNativeDllHash(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var hash = Convert.ToHexString(SHA256.HashData(stream));
            return Array.Exists(AllowedSiblingNativeDllSha256, allowed => string.Equals(allowed, hash, StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    internal static void CopySiblingNativeDlls(string sourceExePath, string targetDirectory)
    {
        var sourceDir = Path.GetDirectoryName(sourceExePath);
        if (string.IsNullOrWhiteSpace(sourceDir) ||
            !Directory.Exists(sourceDir) ||
            MachineStateSecurity.IsReparsePointInPath(targetDirectory) ||
            string.Equals(
                Path.GetFullPath(sourceDir).TrimEnd(Path.DirectorySeparatorChar),
                Path.GetFullPath(targetDirectory).TrimEnd(Path.DirectorySeparatorChar),
                StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        foreach (var dllPath in Directory.EnumerateFiles(sourceDir, "*.dll", SearchOption.TopDirectoryOnly))
        {
            var fileName = Path.GetFileName(dllPath);
            if (!Array.Exists(AllowedSiblingNativeDlls, allowed => string.Equals(allowed, fileName, StringComparison.OrdinalIgnoreCase)))
            {
                ServiceInstallLog.Write($"install: skipped non-allowlisted sibling library {fileName}");
                continue;
            }

            var destPath = Path.Combine(targetDirectory, fileName);
            if (IsReparsePoint(dllPath) || IsReparsePoint(destPath))
            {
                ServiceInstallLog.Write($"install: skipped reparse-point sibling library {fileName}");
                continue;
            }

            if (!HasAllowedSiblingNativeDllHash(dllPath))
            {
                ServiceInstallLog.Write($"install: skipped sibling library {fileName} with unexpected SHA-256");
                continue;
            }

            CopyWithRetry(dllPath, destPath);
            if (!FilesMatch(dllPath, destPath))
            {
                throw new IOException($"Copied native companion '{fileName}' does not match the source file.");
            }

            MachineStateSecurity.EnsureFile(destPath, usersMayRead: false);
            ServiceInstallLog.Write($"install: copied native companion {fileName} to protected service directory");
        }
    }

    private static bool IsReparsePoint(string path)
    {
        try
        {
            return File.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    private static bool IsReparsePointInPath(string path)
    {
        var current = Path.GetFullPath(path);
        while (!string.IsNullOrEmpty(current))
        {
            if (File.Exists(current) || Directory.Exists(current))
            {
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                {
                    return true;
                }
            }

            var parent = Path.GetDirectoryName(current);
            if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.Ordinal))
            {
                break;
            }

            current = parent;
        }

        return false;
    }

    private static void TryMigrateLegacyPrivacyConfig(string targetPath)
    {
        if (File.Exists(targetPath) || IsReparsePointInPath(targetPath))
        {
            return;
        }

        var machineBase = LockTier.Contracts.LockTierPaths.MachineBaseDirectory;
        foreach (var legacyDir in new[] { "Ironshroud", "Axiom", LockTier.Contracts.LegacyIdentity.DataDirectoryName })
        {
            var legacyPath = Path.Combine(machineBase, legacyDir, "privacy-shield.json");
            try
            {
                if (!File.Exists(legacyPath) || IsReparsePointInPath(legacyPath))
                {
                    continue;
                }

                // Trust only SYSTEM (S-1-5-18) or Administrators (S-1-5-32-544) owned legacy files.
                var info = new FileInfo(legacyPath);
                var ownerSid = info.GetAccessControl().GetOwner(typeof(SecurityIdentifier))?.Value;
                if (ownerSid is not ("S-1-5-18" or "S-1-5-32-544"))
                {
                    ServiceInstallLog.Write($"install warning: skipped untrusted legacy Privacy Shield config at {legacyPath} (owner={ownerSid ?? "unknown"})");
                    continue;
                }

                // Bound size and validate JSON structure before migrating into ProgramData\LockTier.
                if (info.Length is <= 0 or > 512 * 1024)
                {
                    ServiceInstallLog.Write($"install warning: skipped oversized/empty legacy Privacy Shield config at {legacyPath} ({info.Length} bytes)");
                    continue;
                }

                using (var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(legacyPath)))
                {
                    if (doc.RootElement.ValueKind != System.Text.Json.JsonValueKind.Object)
                    {
                        ServiceInstallLog.Write($"install warning: skipped non-object legacy Privacy Shield config at {legacyPath}");
                        continue;
                    }
                }

                var validated = new PrivacyShieldSettingsStore(legacyPath).Load();
                if (validated.Port is not (53 or >= 1024 and <= 65535) ||
                    string.IsNullOrWhiteSpace(validated.UpstreamDns) ||
                    validated.UpstreamDns.Any(char.IsControl))
                {
                    ServiceInstallLog.Write($"install warning: skipped invalid legacy Privacy Shield config at {legacyPath} (port={validated.Port})");
                    continue;
                }

                Directory.CreateDirectory(Path.GetDirectoryName(targetPath)!);
                File.Copy(legacyPath, targetPath, overwrite: false);
                ServiceInstallLog.Write($"install: migrated legacy Privacy Shield config from {legacyPath} to ProgramData\\LockTier");
                return;
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
            {
                ServiceInstallLog.Write($"install warning: could not migrate legacy Privacy Shield config from {legacyPath}: {exception.Message}");
            }
        }
    }

    private static void StopAndDisableLegacyAxiomService()
    {
        var stoppedAnyLegacy = false;
        foreach (var (serviceName, processName) in new[]
                 {
                     ("Axiom", "Axiom.Service"),
                     ("Ironshroud", "Ironshroud.Service"),
                     (LockTier.Contracts.LegacyIdentity.ServiceName, LockTier.Contracts.LegacyIdentity.ProductName + ".Service"),
                 })
        {
            var serviceStoppedCleanly = false;
            try
            {
                if (RunSc($"query {serviceName}") == 0)
                {
                    ServiceInstallLog.Write($"install: legacy {serviceName} Windows service detected — clearing recovery, disabling, and stopping to free port 53.");
                    _ = RunSc($"failure {serviceName} reset= 0 actions= \"\"");
                    _ = RunSc($"config {serviceName} start= disabled");
                    _ = RunSc($"stop {serviceName}");

                    try
                    {
                        using var controller = new ServiceController(serviceName);
                        if (controller.Status != ServiceControllerStatus.Stopped)
                        {
                            controller.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(12));
                        }

                        if (controller.Status == ServiceControllerStatus.Stopped)
                        {
                            serviceStoppedCleanly = true;
                            stoppedAnyLegacy = true;
                            ServiceInstallLog.Write($"install: legacy {serviceName} Windows service stopped cleanly.");
                        }
                    }
                    catch (Exception exception) when (exception is InvalidOperationException or System.ServiceProcess.TimeoutException or System.ComponentModel.Win32Exception)
                    {
                        ServiceInstallLog.Write($"install warning: legacy {serviceName} service stop wait ended: {exception.Message}");
                    }
                }

                // Always terminate any lingering orphaned legacy service process even when sc query
                // returned non-zero (e.g., already unregistered service still holding port 53).
                foreach (var proc in Process.GetProcessesByName(processName))
                {
                    try
                    {
                        if (!serviceStoppedCleanly || !proc.HasExited)
                        {
                            ServiceInstallLog.Write($"install: terminating lingering legacy process {processName} (pid={proc.Id}) to release port 53.");
                            proc.Kill(entireProcessTree: true);
                            proc.WaitForExit(5000);
                            stoppedAnyLegacy = true;
                        }
                    }
                    catch (Exception exception) when (exception is InvalidOperationException or System.ComponentModel.Win32Exception)
                    {
                        // Best effort.
                    }
                    finally
                    {
                        proc.Dispose();
                    }
                }
            }
            catch (Exception exception) when (exception is InvalidOperationException or IOException or System.ComponentModel.Win32Exception)
            {
                ServiceInstallLog.Write($"install warning: legacy {serviceName} service cleanup error: {exception.Message}");
            }
        }

        if (stoppedAnyLegacy)
        {
            // Give the OS TCP/UDP stack a brief moment to finish releasing port 53 sockets.
            Thread.Sleep(500);
        }
    }

    private const uint MoveFileDelayUntilReboot = 0x4;
    private const int WtsUserName = 5;
    private const int WtsDomainName = 7;

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSQuerySessionInformationW(
        IntPtr hServer,
        uint sessionId,
        int infoClass,
        out IntPtr buffer,
        out uint bytesReturned);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr memory);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveFileEx(string lpExistingFileName, string? lpNewFileName, uint dwFlags);
}

/// <summary>Which SID the service pipe is bound to, where it came from, and any warning or error.</summary>
internal sealed record AllowedSidDecision(string? Sid, string Source, string? Warning, string? Error);
