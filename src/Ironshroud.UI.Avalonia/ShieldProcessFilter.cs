// SPDX-License-Identifier: GPL-3.0-or-later
using Ironshroud.Core.Protection;

namespace Ironshroud.UI.Avalonia;

/// <summary>
/// Desktop view of <see cref="ProtectedProcesses"/>. The list itself lives in Ironshroud.Core so the
/// service enforces exactly the same set (it refuses Ironshroud Shield block decisions for these
/// executables, whatever the IPC caller sends).
/// </summary>
internal static class ShieldProcessFilter
{
    internal const string MacHelperDirectory = ProtectedProcesses.MacHelperDirectory;

    internal const string MacInstalledBundle = ProtectedProcesses.MacInstalledBundle;

    internal const string MacFilterExtensionBundle = ProtectedProcesses.MacFilterExtensionBundle;

    public static bool IsIgnored(string? appPath) => ProtectedProcesses.IsIgnored(appPath);

    public static bool IsCriticalSystemProcess(string? appName, string? appPath) =>
        ProtectedProcesses.IsCriticalSystemProcess(appName, appPath);

    internal static bool IsMacSystemPath(string path) => ProtectedProcesses.IsMacSystemPath(path);

    internal static bool IsInOwnBundle(string path, string? bundleRoot) =>
        ProtectedProcesses.IsInOwnBundle(path, bundleRoot);

    internal static string? BundleRootOf(string baseDirectory) => ProtectedProcesses.BundleRootOf(baseDirectory);

    internal static bool IsMacOwnPath(string path, string? runningBundleRoot) =>
        ProtectedProcesses.IsMacOwnPath(path, runningBundleRoot);

    internal static bool IsLinuxOwnPath(string path) => ProtectedProcesses.IsLinuxOwnPath(path);
}
