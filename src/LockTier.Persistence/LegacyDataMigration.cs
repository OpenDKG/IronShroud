// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32;
using LockTier.Contracts;
using LockTier.Contracts.NetworkRecovery;

namespace LockTier.Persistence;

/// <summary>
/// One-time migration from the old public name to LockTier. It is the only runtime code allowed to
/// know the old path, database, service, startup and feed names. User data is moved or merged, never
/// discarded because of a failed migration.
/// </summary>
public static class LegacyDataMigration
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";

    public static void Migrate(bool stopLegacyProcesses = false)
    {
        if (stopLegacyProcesses)
        {
            StopProcess(LegacyIdentity.ProductName + ".Desktop");
            StopProcess(LegacyIdentity.ProductName + ".Service");
            StopProcess("Ironshroud.Desktop");
            StopProcess("Ironshroud.Service");
        }

        // Migrate previous public names (Axiom/Netpetra and Ironshroud v1.0–v1.1) into LockTier.
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var local = LockTierPaths.UserBaseDirectory;
        var common = LockTierPaths.MachineBaseDirectory;
        foreach (var legacyDir in new[] { LegacyIdentity.DataDirectoryName, "Axiom", "Ironshroud" })
        {
            MigrateDirectory(
                Path.Combine(local, legacyDir),
                Path.Combine(local, DatabasePaths.DataDirectoryName));
            MigrateDirectory(
                Path.Combine(common, legacyDir),
                Path.Combine(common, DatabasePaths.DataDirectoryName),
                requireTrustedOwner: true);
        }

        RemoveLegacyAutostart();
    }

    private static void MigrateDirectory(string oldDirectory, string newDirectory, bool requireTrustedOwner = false)
    {
        // Never follow a junction a standard user could have planted for the legacy name.
        if (PathSafety.IsReparsePointInPath(oldDirectory) ||
            PathSafety.IsReparsePointInPath(newDirectory))
        {
            return;
        }

        if (!Directory.Exists(oldDirectory))
        {
            return;
        }

        // Machine-wide legacy content is configuration/state input consumed by the SYSTEM service,
        // while the legacy folder sits in the user-writable ProgramData root (BUILTIN\Users may
        // create folders there). Only import it when the source and every imported entry are owned
        // by SYSTEM or Administrators; an unprivileged user planting C:\ProgramData\Netpetra must
        // not be able to inject trusted settings, snapshots or databases into ProgramData\LockTier.
        if (requireTrustedOwner && !IsTrustedOwner(oldDirectory, isDirectory: true))
        {
            TryLog(newDirectory, new InvalidOperationException(
                "Refused machine-wide legacy data: source directory is not owned by SYSTEM or Administrators."));
            return;
        }

        try
        {
            if (!Directory.Exists(newDirectory))
            {
                Directory.Move(oldDirectory, newDirectory);
            }
            else
            {
                MergeDirectory(oldDirectory, newDirectory, requireTrustedOwner);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // A locked database or running agent must not cause data loss. Keep the old tree and
            // retry on the next launch.
            TryLog(newDirectory, exception);
            return;
        }

        RenameDatabaseFiles(newDirectory);
        MigrateStarterFeed(newDirectory);
        UpgradeLegacyNetworkRecoveryHeader(newDirectory);
    }

    private static void UpgradeLegacyNetworkRecoveryHeader(string directory)
    {
        var path = Path.Combine(directory, NetworkRecoverySnapshotStore.FileName);
        if (!File.Exists(path) || IsReparsePoint(path))
        {
            return;
        }

        try
        {
            var raw = File.ReadAllText(path);
            if (raw.StartsWith("locktier-network-recovery=2", StringComparison.Ordinal))
            {
                return;
            }

            var read = NetworkRecoverySnapshotStore.Read(path);
            if (read.Status == NetworkRecoverySnapshotReadStatus.Valid && read.Snapshot is not null)
            {
                _ = NetworkRecoverySnapshotStore.TryWrite(path, read.Snapshot, out _);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            TryLog(directory, exception);
        }
    }

    private static void MergeDirectory(string source, string destination, bool requireTrustedOwner = false)
    {
        // Move non-conflicting content into the new tree so the old name disappears after a
        // successful migration. Conflicting files stay in the old tree for manual recovery.
        foreach (var directory in Directory.EnumerateDirectories(source))
        {
            if (IsReparsePoint(directory) ||
                (requireTrustedOwner && !IsTrustedOwner(directory, isDirectory: true)))
            {
                continue;
            }

            var target = Path.Combine(destination, Path.GetFileName(directory));
            try
            {
                if (!Directory.Exists(target))
                {
                    Directory.Move(directory, target);
                }
                else
                {
                    MergeDirectory(directory, target, requireTrustedOwner);
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                TryLog(destination, exception);
            }
        }

        foreach (var file in Directory.EnumerateFiles(source))
        {
            if (IsReparsePoint(file) ||
                (requireTrustedOwner && !IsTrustedOwner(file, isDirectory: false)))
            {
                continue;
            }

            var target = Path.Combine(destination, Path.GetFileName(file));
            try
            {
                if (!File.Exists(target))
                {
                    File.Move(file, target);
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                TryLog(destination, exception);
            }
        }

        MergeJsonLines(source, destination, "agent-evidence.jsonl", requireTrustedOwner);
        MergeJsonLines(source, destination, "privacy-shield-blocked.jsonl", requireTrustedOwner);

        try
        {
            if (!Directory.EnumerateFileSystemEntries(source).Any())
            {
                Directory.Delete(source);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            TryLog(destination, exception);
        }
    }

    private static void MergeJsonLines(string sourceDirectory, string destinationDirectory, string fileName, bool requireTrustedOwner)
    {
        var source = Path.Combine(sourceDirectory, fileName);
        var destination = Path.Combine(destinationDirectory, fileName);
        if (!File.Exists(source))
        {
            return;
        }

        // Apply the same reparse-point and trusted-owner checks as every other migrated entry,
        // so an unprivileged user cannot inject or link JSONL lines into ProgramData\LockTier.
        if (IsReparsePoint(source) ||
            (requireTrustedOwner && !IsTrustedOwner(source, isDirectory: false)))
        {
            return;
        }

        try
        {
            var lines = new HashSet<string>(StringComparer.Ordinal);
            if (File.Exists(destination))
            {
                foreach (var line in File.ReadLines(destination))
                {
                    if (!string.IsNullOrWhiteSpace(line))
                    {
                        lines.Add(line);
                    }
                }
            }

            foreach (var line in File.ReadLines(source))
            {
                if (!string.IsNullOrWhiteSpace(line))
                {
                    lines.Add(line);
                }
            }

            File.WriteAllLines(destination, lines.OrderBy(line => line, StringComparer.Ordinal));
            File.Delete(source);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            TryLog(destinationDirectory, exception);
        }
    }

    private static void RenameDatabaseFiles(string directory)
    {
        foreach (var legacyDb in new[] { LegacyIdentity.DatabaseFileName, "axiom.db", "ironshroud.db" })
        {
            RenameIfNeeded(
                Path.Combine(directory, legacyDb),
                Path.Combine(directory, DatabasePaths.DatabaseFileName));
            RenameIfNeeded(
                Path.Combine(directory, legacyDb + "-wal"),
                Path.Combine(directory, DatabasePaths.DatabaseFileName + "-wal"));
            RenameIfNeeded(
                Path.Combine(directory, legacyDb + "-shm"),
                Path.Combine(directory, DatabasePaths.DatabaseFileName + "-shm"));
        }
    }

    private static void RenameIfNeeded(string source, string destination)
    {
        if (!File.Exists(source))
        {
            return;
        }

        if (!File.Exists(destination))
        {
            File.Move(source, destination);
        }
    }

    private static void MigrateStarterFeed(string directory)
    {
        var path = Path.Combine(directory, "community-feed.json");
        if (!File.Exists(path))
        {
            return;
        }

        try
        {
            var text = File.ReadAllText(path);
            var updated = text
                .Replace(LegacyIdentity.StarterFeedUrl, "locktier://starter", StringComparison.OrdinalIgnoreCase)
                .Replace("axiom://starter", "locktier://starter", StringComparison.OrdinalIgnoreCase)
                .Replace("ironshroud://starter", "locktier://starter", StringComparison.OrdinalIgnoreCase);
            if (!string.Equals(text, updated, StringComparison.Ordinal))
            {
                File.WriteAllText(path, updated);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            TryLog(directory, exception);
        }
    }

    private static void RemoveLegacyAutostart()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true);
            key?.DeleteValue(LegacyIdentity.AutostartValueName, throwOnMissingValue: false);
            key?.DeleteValue("Axiom", throwOnMissingValue: false);
            key?.DeleteValue("IronShroud", throwOnMissingValue: false);
            key?.DeleteValue("Ironshroud", throwOnMissingValue: false);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
        }
    }

    private static void StopProcess(string processName)
    {
        try
        {
            foreach (var process in Process.GetProcessesByName(processName))
            {
                using (process)
                {
                    process.Kill(entireProcessTree: true);
                    process.WaitForExit(5_000);
                }
            }
        }
        catch (Exception exception) when (exception is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
        }
    }

    private static bool IsReparsePoint(string path)
    {
        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    private static bool IsTrustedOwner(string path, bool isDirectory)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        return IsTrustedOwnerWindows(path, isDirectory);
    }

    [SupportedOSPlatform("windows")]
    private static bool IsTrustedOwnerWindows(string path, bool isDirectory)
    {
        try
        {
            SecurityIdentifier? owner;
            if (isDirectory)
            {
                owner = new DirectoryInfo(path)
                    .GetAccessControl(AccessControlSections.Owner)
                    .GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            }
            else
            {
                owner = new FileInfo(path)
                    .GetAccessControl(AccessControlSections.Owner)
                    .GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            }

            return owner is not null &&
                   (owner.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                    owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or System.Security.SecurityException or
                     InvalidOperationException or PlatformNotSupportedException)
        {
            return false;
        }
    }

    private static void TryLog(string directory, Exception exception)
    {
        try
        {
            Directory.CreateDirectory(directory);
            File.AppendAllText(
                Path.Combine(directory, "migration.log"),
                $"{DateTimeOffset.UtcNow:O} {exception.GetType().Name}: {exception.Message}{Environment.NewLine}");
        }
        catch
        {
        }
    }
}
