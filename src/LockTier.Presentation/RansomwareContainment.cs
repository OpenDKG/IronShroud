// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;

namespace LockTier.Presentation;

public sealed record RansomwareContainmentResult(
    string Action,
    bool ProcessTerminated,
    bool FileQuarantined,
    IReadOnlyList<string> TerminatedProcesses,
    string DetailSuffix);

/// <summary>
/// Active user-mode containment for Layer 06 Anti-Ransomware in Block mode.
/// Uses the documented Windows Restart Manager API (<c>rstrtmgr.dll</c>) to locate any non-system
/// process holding/modifying a ransomware-affected file and terminates its process tree, while
/// enforcing a strict allowlist so Windows system components, IDEs, browsers, cloud-sync agents,
/// and LockTier binaries can never be terminated.
/// </summary>
public static class RansomwareContainment
{
    private const int ErrorMoreData = 234;

    private static readonly HashSet<string> ProtectedProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "system", "idle", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "svchost",
        "dwm", "explorer", "sihost", "taskhostw", "fontdrvhost", "ctfmon", "conhost", "runtimebroker",
        "searchindexer", "searchhost", "msmpeng", "nissrv", "securityhealthservice", "smartscreen",
        "spoolsv", "audiodg", "werfault", "msiexec", "trustedinstaller", "tiworker",
        "locktier.desktop", "locktier.service", "locktier", "locktierd", "locktier-neurald",
        "membridged", "membridge-mcp", "locktier.mcpguard", "locktier.setup",
        "onedrive", "dropbox", "googledrivesync", "icloudservices",
        "devenv", "code", "cursor", "windsurf", "rider64", "idea64", "pycharm64", "webstorm64",
        "git", "git-remote-https", "dotnet", "msbuild", "cargo", "rustc",
        "chrome", "msedge", "firefox", "brave", "opera", "vivaldi",
        "winword", "excel", "powerpnt", "outlook", "teams", "antigravity", "openchamber", "opencode",
    };

    internal static Func<string, IReadOnlyList<(int Pid, string Name, string? ExecutablePath)>>? LockingProcessResolverForTests { get; set; }

    internal static Func<int, bool>? ProcessTerminatorForTests { get; set; }

    public static bool IsProtectedFromTermination(int pid, string? processName, string? executablePath)
    {
        if (pid <= 4 || pid == Environment.ProcessId)
        {
            return true;
        }

        var normalizedName = (processName ?? string.Empty).Trim();
        if (normalizedName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            normalizedName = normalizedName[..^4];
        }

        if (normalizedName.Length > 0 && ProtectedProcessNames.Contains(normalizedName))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(executablePath))
        {
            var p = executablePath.Trim();
            if (LocalQuarantineStore.IsProtectedSystemPath(p) ||
                p.Contains(@"\Windows\", StringComparison.OrdinalIgnoreCase) ||
                p.Contains(@"\LockTier\", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static RansomwareContainmentResult TryContain(
        RansomwareAlert alert,
        bool isBlockMode,
        LocalQuarantineStore? quarantineStore = null)
    {
        ArgumentNullException.ThrowIfNull(alert);
        if (!isBlockMode)
        {
            return new RansomwareContainmentResult(
                Action: "DETECTED",
                ProcessTerminated: false,
                FileQuarantined: false,
                TerminatedProcesses: [],
                DetailSuffix: " (Audit mode — alert only; switch to Block mode for automatic encryptor termination.)");
        }

        var terminated = new List<string>();
        var lockingProcesses = FindLockingProcesses(alert.FilePath);
        foreach (var (pid, name, exePath) in lockingProcesses)
        {
            if (IsProtectedFromTermination(pid, name, exePath))
            {
                continue;
            }

            if (TerminateProcessTree(pid))
            {
                var label = string.IsNullOrWhiteSpace(exePath)
                    ? $"{name} (PID {pid})"
                    : $"{name} (PID {pid}, {exePath})";
                terminated.Add(label);
            }
        }

        var fileQuarantined = false;
        if (quarantineStore is not null &&
            alert.Indicator.StartsWith("ioc:behavior:ransomware-note:", StringComparison.OrdinalIgnoreCase) &&
            !string.IsNullOrWhiteSpace(alert.FilePath) &&
            File.Exists(alert.FilePath) &&
            !LocalQuarantineStore.IsProtectedSystemPath(alert.FilePath))
        {
            var q = quarantineStore.QuarantineFile(alert.FilePath, $"Layer 06 Anti-Ransomware ({alert.Reason})");
            fileQuarantined = q.Success;
        }

        if (terminated.Count > 0 || fileQuarantined)
        {
            var parts = new List<string>();
            if (terminated.Count > 0)
            {
                parts.Add($"Terminated active encryptor process: {string.Join("; ", terminated)}");
            }

            if (fileQuarantined)
            {
                parts.Add("Quarantined ransom note in Safe Quarantine Vault");
            }

            return new RansomwareContainmentResult(
                Action: "BLOCKED",
                ProcessTerminated: terminated.Count > 0,
                FileQuarantined: fileQuarantined,
                TerminatedProcesses: terminated,
                DetailSuffix: " — " + string.Join(". ", parts) + ".");
        }

        return new RansomwareContainmentResult(
            Action: "DETECTED",
            ProcessTerminated: false,
            FileQuarantined: false,
            TerminatedProcesses: [],
            DetailSuffix: " — No active non-system file-locking process remained when checked. Enable Windows Defender Controlled Folder Access (Device Shield → OS Hardening) for zero-file kernel blocking.");
    }

    private static bool TerminateProcessTree(int pid)
    {
        if (ProcessTerminatorForTests is not null)
        {
            return ProcessTerminatorForTests(pid);
        }

        try
        {
            using var proc = Process.GetProcessById(pid);
            if (proc.HasExited)
            {
                return false;
            }

            proc.Kill(entireProcessTree: true);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static IReadOnlyList<(int Pid, string Name, string? ExecutablePath)> FindLockingProcesses(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return [];
        }

        if (LockingProcessResolverForTests is not null)
        {
            return LockingProcessResolverForTests(filePath);
        }

        if (!OperatingSystem.IsWindows() || !File.Exists(filePath))
        {
            return [];
        }

        var results = new List<(int Pid, string Name, string? ExecutablePath)>();
        var sessionKey = Guid.NewGuid().ToString("N");
        if (RmStartSession(out var sessionHandle, 0, sessionKey) != 0)
        {
            return results;
        }

        try
        {
            string[] resources = [filePath];
            if (RmRegisterResources(sessionHandle, (uint)resources.Length, resources, 0, null, 0, null) != 0)
            {
                return results;
            }

            uint needed = 0;
            uint count = 0;
            uint rebootReasons = 0;
            var res = RmGetList(sessionHandle, out needed, ref count, null, ref rebootReasons);
            if (res == ErrorMoreData && needed > 0)
            {
                var infos = new RM_PROCESS_INFO[needed];
                count = needed;
                res = RmGetList(sessionHandle, out needed, ref count, infos, ref rebootReasons);
                if (res == 0)
                {
                    for (var i = 0; i < count; i++)
                    {
                        var pid = infos[i].Process.dwProcessId;
                        var name = infos[i].strAppName ?? string.Empty;
                        string? exePath = null;
                        try
                        {
                            using var p = Process.GetProcessById(pid);
                            if (string.IsNullOrWhiteSpace(name))
                            {
                                name = p.ProcessName;
                            }

                            exePath = p.MainModule?.FileName;
                        }
                        catch
                        {
                        }

                        results.Add((pid, name, exePath));
                    }
                }
            }
        }
        catch
        {
        }
        finally
        {
            _ = RmEndSession(sessionHandle);
        }

        return results;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RM_UNIQUE_PROCESS
    {
        public int dwProcessId;
        public System.Runtime.InteropServices.ComTypes.FILETIME ProcessStartTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RM_PROCESS_INFO
    {
        public RM_UNIQUE_PROCESS Process;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string strAppName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string strServiceShortName;
        public int ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;
        [MarshalAs(UnmanagedType.Bool)]
        public bool bRestartable;
    }

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, string strSessionKey);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmRegisterResources(
        uint pSessionHandle,
        uint nFiles,
        string[] rgsFilenames,
        uint nApplications,
        [In] RM_UNIQUE_PROCESS[]? rgApplications,
        uint nServices,
        string[]? rgsServiceNames);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmGetList(
        uint dwSessionHandle,
        out uint pnProcInfoNeeded,
        ref uint pnProcInfo,
        [In, Out] RM_PROCESS_INFO[]? rgAffectedApps,
        ref uint lpdwRebootReasons);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmEndSession(uint pSessionHandle);
}
