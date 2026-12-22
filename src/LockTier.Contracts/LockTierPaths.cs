// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.InteropServices;

namespace LockTier.Contracts;

/// <summary>Operating system families that have their own data-root conventions.</summary>
public enum LockTierPlatform
{
    Windows = 0,
    MacOS = 1,
    Linux = 2,
}

/// <summary>
/// Single source of truth for LockTier's machine-wide and per-user data roots and for deciding
/// whether the current process is the background service. Windows results are identical to the
/// historical <c>%ProgramData%\LockTier</c> / <c>%LocalAppData%\LockTier</c> and
/// <c>!Environment.UserInteractive</c> logic; Unix needs its own rules because
/// <see cref="Environment.SpecialFolder.CommonApplicationData"/> is <c>/usr/share</c> there and
/// <see cref="Environment.UserInteractive"/> is always true.
/// </summary>
public static class LockTierPaths
{
    public const string DirectoryName = "LockTier";

    /// <summary>Data directory name on Linux (<c>/var/lib/locktier</c>).</summary>
    public const string LinuxDirectoryName = "locktier";

    /// <summary>Overrides the data directory of the database and Privacy Shield files.</summary>
    public const string DataDirectoryVariable = "LOCKTIER_DATA_DIR";

    /// <summary>Set to <c>1</c> by the launchd plist so the daemon knows it is the service.</summary>
    public const string ServiceVariable = "LOCKTIER_SERVICE";

    public const string MacMachineBase = "/Library/Application Support";

    public const string LinuxMachineBase = "/var/lib";

    public static LockTierPlatform CurrentPlatform =>
        OperatingSystem.IsWindows() ? LockTierPlatform.Windows
        : OperatingSystem.IsMacOS() ? LockTierPlatform.MacOS
        : LockTierPlatform.Linux;

    /// <summary>
    /// Parent directory of the machine data directory: <c>%ProgramData%</c> on Windows,
    /// <c>/Library/Application Support</c> on macOS and <c>/var/lib</c> on Linux.
    /// </summary>
    public static string MachineBaseDirectory => MachineBaseDirectoryFor(
        CurrentPlatform,
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));

    /// <summary>
    /// Overrides the machine data directory on Unix (development and non-root runs of the daemon,
    /// e.g. <c>LOCKTIER_DATA_ROOT=$TMPDIR/locktier</c>). Ignored on Windows, where ProgramData is the
    /// only machine root the service and its ACL hardening know.
    /// </summary>
    public const string MachineDataRootVariable = "LOCKTIER_DATA_ROOT";

    /// <summary>Machine-wide data directory (service database, shield, privacy, filter state).</summary>
    public static string MachineDataDirectory => MachineDataDirectoryFor(
        CurrentPlatform,
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        Environment.GetEnvironmentVariable(MachineDataRootVariable));

    /// <summary>Parent directory of the per-user data directory (LocalApplicationData).</summary>
    public static string UserBaseDirectory =>
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

    /// <summary>Per-user data directory (<c>~/Library/Application Support/LockTier</c> on macOS).</summary>
    public static string UserDataDirectory => Path.Combine(UserBaseDirectory, DirectoryName);

    /// <summary>
    /// True for the installed background service: a non-interactive process on Windows; on Unix a
    /// process started with <c>LOCKTIER_SERVICE=1</c> or running with effective uid 0.
    /// </summary>
    public static bool IsServiceProcess => IsServiceProcessFor(
        CurrentPlatform,
        Environment.UserInteractive,
        Environment.GetEnvironmentVariable(ServiceVariable),
        CurrentPlatform == LockTierPlatform.Windows ? uint.MaxValue : SafeGetEffectiveUserId());

    /// <summary>Data directory for the current process: machine for the service, user otherwise.</summary>
    public static string ProcessDataDirectory => IsServiceProcess ? MachineDataDirectory : UserDataDirectory;

    /// <summary>
    /// Directory for service state that is private to the service account (threat-share queue,
    /// Privacy Shield blocked history). On Windows this stays the service account's own
    /// <c>%LocalAppData%\LockTier</c> as before. On Unix the root daemon has no meaningful per-user
    /// profile, so the service uses the machine data directory (files are created owner-only there)
    /// and an interactive run keeps the per-user directory.
    /// </summary>
    public static string ServicePrivateDataDirectory => ServicePrivateDataDirectoryFor(
        CurrentPlatform,
        CurrentPlatform != LockTierPlatform.Windows && IsServiceProcess,
        UserBaseDirectory,
        MachineDataDirectory);

    public static string ServicePrivateDataDirectoryFor(
        LockTierPlatform platform,
        bool isService,
        string localApplicationData,
        string machineDataDirectory) =>
        platform != LockTierPlatform.Windows && isService
            ? machineDataDirectory
            : Path.Combine(localApplicationData, DirectoryName);

    public static string MachineBaseDirectoryFor(LockTierPlatform platform, string? commonApplicationData) =>
        platform switch
        {
            LockTierPlatform.Windows => commonApplicationData ?? string.Empty,
            LockTierPlatform.MacOS => MacMachineBase,
            _ => LinuxMachineBase,
        };

    public static string MachineDataDirectoryFor(LockTierPlatform platform, string? commonApplicationData) =>
        Path.Combine(
            MachineBaseDirectoryFor(platform, commonApplicationData),
            platform == LockTierPlatform.Linux ? LinuxDirectoryName : DirectoryName);

    /// <summary>Pure rule with the Unix-only <c>LOCKTIER_DATA_ROOT</c> override (Windows ignores it).</summary>
    public static string MachineDataDirectoryFor(LockTierPlatform platform, string? commonApplicationData, string? machineDataRootOverride) =>
        platform != LockTierPlatform.Windows && !string.IsNullOrWhiteSpace(machineDataRootOverride)
            ? Path.GetFullPath(machineDataRootOverride.Trim())
            : MachineDataDirectoryFor(platform, commonApplicationData);

    /// <summary>Pure service-mode decision so every platform rule is unit-testable.</summary>
    public static bool IsServiceProcessFor(
        LockTierPlatform platform,
        bool userInteractive,
        string? serviceVariable,
        uint effectiveUserId)
    {
        if (platform == LockTierPlatform.Windows)
        {
            return !userInteractive;
        }

        return string.Equals(serviceVariable?.Trim(), "1", StringComparison.Ordinal) ||
               effectiveUserId == 0;
    }

    private static uint SafeGetEffectiveUserId()
    {
        try
        {
            return NativeMethods.geteuid();
        }
        catch (Exception exception) when (exception is DllNotFoundException or EntryPointNotFoundException)
        {
            return uint.MaxValue;
        }
    }

    private static class NativeMethods
    {
        [DllImport("libc", EntryPoint = "geteuid")]
        internal static extern uint geteuid();
    }
}
