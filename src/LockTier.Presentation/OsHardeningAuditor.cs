// SPDX-License-Identifier: GPL-3.0-or-later
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.Versioning;
using System.Security;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32;

namespace LockTier.Presentation;

/// <summary>Tri-state registry read: known DWORD, key/value missing, or unreadable/denied.</summary>
internal readonly record struct WindowsRegistryRead(bool Succeeded, int? Value);

public sealed record HardeningCheckItem(
    string Id,
    string Title,
    string Status,
    string Detail,
    string Remediation,
    bool CanAutoRemediate = false,
    string? RollbackCommand = null,
    bool RequiresRestart = false,
    string PlainExplanation = "");

public sealed record HardeningPostureSummary(
    int ScorePercent,
    int PassedCount,
    int WarningCount,
    int TotalCount,
    IReadOnlyList<HardeningCheckItem> Checks);

public sealed record HardeningRemediationResult(
    string CheckId,
    bool Applied,
    string Message,
    string? RollbackCommand = null,
    string? ManualSettingsUri = null);

/// <summary>
/// Layer 12: Cross-platform (Windows, Linux, macOS, CLI) OS security posture auditor
/// and opt-in safe 1-click hardening engine with explicit rollback commands.
/// Read-only by default; mutates settings ONLY when ApplySafeRemediation is explicitly invoked.
/// </summary>
public static class OsHardeningAuditor
{
    public static HardeningPostureSummary RunAuditWithScore()
    {
        var checks = RunAudit();
        var passed = checks.Count(c => string.Equals(c.Status, "PASS", StringComparison.OrdinalIgnoreCase));
        var warnings = checks.Count(c => string.Equals(c.Status, "WARN", StringComparison.OrdinalIgnoreCase));
        var total = checks.Count;
        var score = total > 0 ? (int)Math.Round(100.0 * passed / total) : 100;
        return new HardeningPostureSummary(score, passed, warnings, total, checks);
    }

    /// <summary>
    /// Applies a single safe, reversible OS hardening remediation for <paramref name="checkId"/>
    /// and returns an explicit rollback command. Never touches fragile kernel/boot settings.
    /// </summary>
    public static HardeningRemediationResult ApplySafeRemediation(string checkId)
    {
        if (string.IsNullOrWhiteSpace(checkId))
        {
            return new HardeningRemediationResult(string.Empty, false, "Check ID cannot be empty.");
        }

        var id = checkId.Trim().ToLowerInvariant();
        if (OperatingSystem.IsWindows())
        {
            var powershellPath = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
            var regPath = Path.Combine(Environment.SystemDirectory, "reg.exe");
            return id switch
            {
                "win.defender.cfa" => ApplyWindowsControlledFolderAccess(powershellPath, enable: true),
                "win.lsa.ppl" => RunRemediationCommand(
                    id,
                    regPath,
                    @"add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 1 /f",
                    "Enabled LSA Protection (RunAsPPL). Restart Windows for this change to take full effect.",
                    @"reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 0 /f"),
                "win.smb1" => RunRemediationCommand(
                    id,
                    powershellPath,
                    "-NoProfile -NonInteractive -Command \"$ErrorActionPreference='Stop'; Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force\"",
                    "Disabled legacy SMBv1 server protocol.",
                    "powershell -Command \"Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force\""),
                _ => new HardeningRemediationResult(id, false, $"Check '{id}' requires manual remediation (not auto-applied for safety)."),
            };
        }

        if (OperatingSystem.IsLinux())
        {
            return id switch
            {
                "linux.firewall" => RunRemediationCommand(
                    id,
                    ResolveExistingTool("/usr/sbin/ufw", "/usr/bin/ufw", "/sbin/ufw", "/bin/ufw"),
                    "--force enable",
                    "Enabled Linux UFW host firewall.",
                    "sudo ufw disable"),
                "locktier.daemon" => RunRemediationCommand(
                    id,
                    ResolveExistingTool("/usr/bin/systemctl", "/bin/systemctl"),
                    "enable --now locktierd",
                    "Enabled and started locktierd systemd service.",
                    "sudo systemctl disable --now locktierd"),
                _ => new HardeningRemediationResult(id, false, $"Check '{id}' requires manual remediation (not auto-applied for safety)."),
            };
        }

        if (OperatingSystem.IsMacOS())
        {
            return id switch
            {
                "macos.firewall" => RunRemediationCommand(
                    id,
                    "/usr/libexec/ApplicationFirewall/socketfilterfw",
                    "--setglobalstate on",
                    "Enabled macOS Application Firewall.",
                    "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate off"),
                "macos.gatekeeper" => RunRemediationCommand(
                    id,
                    ResolveExistingTool("/usr/sbin/spctl", "/sbin/spctl"),
                    "--master-enable",
                    "Enabled macOS Gatekeeper assessments.",
                    "sudo spctl --master-disable"),
                _ => new HardeningRemediationResult(id, false, $"Check '{id}' requires manual remediation (not auto-applied for safety)."),
            };
        }

        return new HardeningRemediationResult(id, false, "Safe auto-remediation is not supported on this OS.");
    }

    /// <summary>
    /// Reverts a previously applied OS hardening change for <paramref name="checkId"/>.
    /// </summary>
    public static HardeningRemediationResult RollbackSafeRemediation(string checkId)
    {
        if (string.IsNullOrWhiteSpace(checkId))
        {
            return new HardeningRemediationResult(string.Empty, false, "Check ID cannot be empty.");
        }

        var id = checkId.Trim().ToLowerInvariant();
        if (OperatingSystem.IsWindows())
        {
            var powershellPath = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
            var regPath = Path.Combine(Environment.SystemDirectory, "reg.exe");
            return id switch
            {
                "win.defender.cfa" => ApplyWindowsControlledFolderAccess(powershellPath, enable: false),
                "win.lsa.ppl" => RunRemediationCommand(
                    id,
                    regPath,
                    @"add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 0 /f",
                    "Reverted LSA Protection (RunAsPPL = 0). Restart Windows to apply.",
                    null),
                "win.smb1" => RunRemediationCommand(
                    id,
                    powershellPath,
                    "-NoProfile -NonInteractive -Command \"$ErrorActionPreference='Stop'; Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force\"",
                    "Re-enabled legacy SMBv1 server protocol.",
                    null),
                _ => new HardeningRemediationResult(id, false, $"Rollback is not available for '{id}'."),
            };
        }

        return new HardeningRemediationResult(id, false, "Interactive rollback is currently supported on Windows.");
    }

    private static bool IsWindowsAdministrator()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    private static string ResolveExistingTool(params string[] absoluteCandidates)
    {
        foreach (var candidate in absoluteCandidates)
        {
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        return absoluteCandidates[0];
    }

    private static HardeningRemediationResult RunRemediationCommand(
        string checkId,
        string fileName,
        string arguments,
        string successMessage,
        string? rollbackCommand)
    {
        try
        {
            if (OperatingSystem.IsWindows() && !IsWindowsAdministrator())
            {
                return RunElevatedWindowsRemediation(checkId, fileName, arguments, successMessage, rollbackCommand);
            }

            using var proc = new Process();
            proc.StartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            if (!proc.Start())
            {
                return new HardeningRemediationResult(checkId, false, $"Failed to start {fileName}.", rollbackCommand);
            }

            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(10_000))
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch (Exception exception) when (exception is InvalidOperationException or System.ComponentModel.Win32Exception)
                {
                }

                try
                {
                    Task.WaitAll([stdoutTask, stderrTask], 1500);
                }
                catch (AggregateException)
                {
                }

                return new HardeningRemediationResult(
                    checkId,
                    false,
                    $"{fileName} did not finish within 10 seconds and was terminated.",
                    rollbackCommand);
            }

            try
            {
                Task.WaitAll([stdoutTask, stderrTask], 1500);
            }
            catch (AggregateException)
            {
            }

            var stderr = stderrTask.IsCompletedSuccessfully ? stderrTask.Result : string.Empty;
            if (proc.ExitCode == 0)
            {
                return new HardeningRemediationResult(checkId, true, successMessage, rollbackCommand);
            }

            var detail = string.IsNullOrWhiteSpace(stderr)
                ? $"Command exited with code {proc.ExitCode} (administrator/sudo privileges may be required)."
                : stderr.Trim();
            return new HardeningRemediationResult(checkId, false, detail, rollbackCommand);
        }
        catch (Exception ex)
        {
            return new HardeningRemediationResult(checkId, false, ex.Message, rollbackCommand);
        }
    }

    [SupportedOSPlatform("windows")]
    private static HardeningRemediationResult RunElevatedWindowsRemediation(
        string checkId,
        string fileName,
        string arguments,
        string successMessage,
        string? rollbackCommand)
    {
        try
        {
            using var proc = new Process();
            proc.StartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden,
            };
            if (!proc.Start())
            {
                return new HardeningRemediationResult(checkId, false, $"Failed to start elevated {Path.GetFileName(fileName)}.", rollbackCommand);
            }

            if (!proc.WaitForExit(30_000))
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch
                {
                }

                return new HardeningRemediationResult(
                    checkId,
                    false,
                    "Elevated remediation timed out after 30 seconds.",
                    rollbackCommand);
            }

            return proc.ExitCode == 0
                ? new HardeningRemediationResult(checkId, true, successMessage, rollbackCommand)
                : new HardeningRemediationResult(
                    checkId,
                    false,
                    $"Elevated command exited with code {proc.ExitCode}.",
                    rollbackCommand);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return new HardeningRemediationResult(
                checkId,
                false,
                "Administrator confirmation (UAC) was canceled — no system setting was changed.",
                rollbackCommand);
        }
        catch (Exception ex)
        {
            return new HardeningRemediationResult(checkId, false, ex.Message, rollbackCommand);
        }
    }
    public static IReadOnlyList<HardeningCheckItem> RunAudit()
    {
        if (OperatingSystem.IsWindows())
        {
            return RunWindowsAudit();
        }

        if (OperatingSystem.IsMacOS())
        {
            return RunMacOsAudit();
        }

        if (OperatingSystem.IsLinux())
        {
            return RunLinuxAudit();
        }

        return
        [
            new HardeningCheckItem(
                "os.platform",
                "Operating System Posture",
                "INFO",
                "Unsupported platform for OS hardening audit.",
                "Run on Windows, Linux, or macOS."),
        ];
    }

    [SupportedOSPlatform("windows")]
    private static HardeningRemediationResult ApplyWindowsControlledFolderAccess(string powershellPath, bool enable)
    {
        const string checkId = "win.defender.cfa";
        const string ransomwareUri = "windowsdefender://ransomwareprotection";
        var targetState = enable ? "Enabled" : "Disabled";
        var expectedCode = enable ? 1 : 0;
        var rollback = enable
            ? "powershell -Command \"Set-MpPreference -EnableControlledFolderAccess Disabled\""
            : null;
        var successMsg = enable
            ? "Enabled Windows Defender Controlled Folder Access."
            : "Reverted Windows Defender Controlled Folder Access to Disabled.";

        var script =
            $"$ErrorActionPreference='Stop'; Set-MpPreference -EnableControlledFolderAccess {targetState}; " +
            $"$v=(Get-MpPreference).EnableControlledFolderAccess; if ($v -ne {expectedCode}) {{ exit 5 }}";

        var result = RunRemediationCommand(
            checkId,
            powershellPath,
            $"-NoProfile -NonInteractive -Command \"{script}\"",
            successMsg,
            rollback);

        if (result.Applied)
        {
            var verified = ReadWindowsCfaEffectiveValue(ReadWindowsDword, ReadWindowsCfaViaPowerShell);
            if (verified.Succeeded && verified.Value == expectedCode)
            {
                return result;
            }

            if (!verified.Succeeded || verified.Value != expectedCode)
            {
                var action = enable ? "enable" : "disable";
                return new HardeningRemediationResult(
                    checkId,
                    false,
                    $"Windows Defender Tamper Protection (or a third-party antivirus / IT policy) prevented automatic changes. " +
                    $"Opening Windows Security -> Ransomware protection so you can {action} Controlled Folder Access directly, then click 'Re-Scan OS Posture'.",
                    rollback,
                    ManualSettingsUri: ransomwareUri);
            }
        }

        // Preserve UAC cancellation message verbatim without launching Windows Security.
        if (result.Message.Contains("UAC", StringComparison.OrdinalIgnoreCase) ||
            result.Message.Contains("canceled", StringComparison.OrdinalIgnoreCase))
        {
            return result;
        }

        var manualVerb = enable ? "toggle Controlled Folder Access On" : "toggle Controlled Folder Access Off";
        return new HardeningRemediationResult(
            checkId,
            false,
            $"Windows Defender Tamper Protection (or a third-party antivirus / IT policy) blocked the PowerShell change. " +
            $"Opening Windows Security -> Ransomware protection so you can {manualVerb} directly, then click 'Re-Scan OS Posture'.",
            rollback,
            ManualSettingsUri: ransomwareUri);
    }

    [SupportedOSPlatform("windows")]
    private static List<HardeningCheckItem> RunWindowsAudit() =>
        BuildWindowsChecks(
            ReadWindowsDword,
            () => IsPrivacyShieldConfigured(Environment.GetEnvironmentVariable("LOCKTIER_DATA_DIR")),
            ReadWindowsCfaViaPowerShell);

    internal static List<HardeningCheckItem> BuildWindowsChecks(
        Func<string, string, WindowsRegistryRead> readDword,
        Func<bool> privacyShieldActive) =>
        BuildWindowsChecks(readDword, privacyShieldActive, readCfaFallback: null);

    internal static WindowsRegistryRead ReadWindowsCfaEffectiveValue(
        Func<string, string, WindowsRegistryRead> readDword,
        Func<int?>? readCfaFallback)
    {
        var policyCfa = readDword(
            @"SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access",
            "EnableControlledFolderAccess");
        if (policyCfa.Succeeded && policyCfa.Value is not null)
        {
            return policyCfa;
        }

        var localCfa = readDword(
            @"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access",
            "EnableControlledFolderAccess");
        if (localCfa.Succeeded && localCfa.Value is not null)
        {
            return localCfa;
        }

        var fallback = readCfaFallback?.Invoke();
        if (fallback is not null)
        {
            return new WindowsRegistryRead(true, fallback.Value);
        }

        return localCfa;
    }

    [SupportedOSPlatform("windows")]
    private static int? ReadWindowsCfaViaPowerShell()
    {
        var powershellPath = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        var output = TryRunOutput(
            powershellPath,
            "-NoProfile -NonInteractive -Command \"(Get-MpPreference).EnableControlledFolderAccess\"",
            TimeSpan.FromSeconds(2));
        if (string.IsNullOrWhiteSpace(output))
        {
            return null;
        }

        var token = output.Trim().Split(['\r', '\n', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        return int.TryParse(token, out var value) ? value : null;
    }

    internal static List<HardeningCheckItem> BuildWindowsChecks(
        Func<string, string, WindowsRegistryRead> readDword,
        Func<bool> privacyShieldActive,
        Func<int?>? readCfaFallback)
    {
        var items = new List<HardeningCheckItem>();

        // 1. Windows Defender Real-Time Protection
        var rtp = readDword(@"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring");
        if (!rtp.Succeeded)
        {
            items.Add(new HardeningCheckItem(
                "win.defender.rtp",
                "Windows Defender Real-Time Protection",
                "WARN",
                "Could not verify Windows Defender Real-Time Protection (registry key missing or unreadable; a third-party AV or hardened baseline may be in use).",
                "Open Windows Security -> Virus & threat protection and confirm real-time protection is on.",
                PlainExplanation: "Scans files and processes for malware alongside LockTier's network and AI-agent shields."));
        }
        else
        {
            items.Add(rtp.Value == 1
                ? new HardeningCheckItem(
                    "win.defender.rtp",
                    "Windows Defender Real-Time Protection",
                    "WARN",
                    "Real-Time Protection appears disabled.",
                    "Open Windows Security -> Virus & threat protection -> Manage settings -> turn on Real-time protection.",
                    PlainExplanation: "Scans files and processes for malware alongside LockTier's network and AI-agent shields.")
                : new HardeningCheckItem(
                    "win.defender.rtp",
                    "Windows Defender Real-Time Protection",
                    "PASS",
                    "Real-Time Protection is active.",
                    "Keep Defender Real-Time Protection active alongside LockTier.",
                    PlainExplanation: "Scans files and processes for malware alongside LockTier's network and AI-agent shields."));
        }

        // 2. Controlled Folder Access (Ransomware Protection)
        var cfa = ReadWindowsCfaEffectiveValue(readDword, readCfaFallback);
        items.Add(cfa.Succeeded && cfa.Value == 1
            ? new HardeningCheckItem(
                "win.defender.cfa",
                "Controlled Folder Access (Anti-Ransomware)",
                "PASS",
                "Windows Defender Controlled Folder Access is enabled.",
                "powershell -Command \"Set-MpPreference -EnableControlledFolderAccess Enabled\"",
                CanAutoRemediate: true,
                RollbackCommand: "powershell -Command \"Set-MpPreference -EnableControlledFolderAccess Disabled\"",
                PlainExplanation: "Blocks untrusted apps and ransomware from modifying or encrypting files in Documents and Desktop.")
            : new HardeningCheckItem(
                "win.defender.cfa",
                "Controlled Folder Access (Anti-Ransomware)",
                "WARN",
                cfa.Succeeded && cfa.Value == 2
                    ? "Controlled Folder Access is in Audit mode (logging only, not blocking)."
                    : cfa.Succeeded
                        ? "Controlled Folder Access is off."
                        : "Could not verify Controlled Folder Access (registry key missing or unreadable).",
                "powershell -Command \"Set-MpPreference -EnableControlledFolderAccess Enabled\"",
                CanAutoRemediate: true,
                RollbackCommand: "powershell -Command \"Set-MpPreference -EnableControlledFolderAccess Disabled\"",
                PlainExplanation: "Blocks untrusted apps and ransomware from modifying or encrypting files in Documents and Desktop."));

        // 3. LSA Protection (RunAsPPL)
        var ppl = readDword(@"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL");
        items.Add(ppl.Succeeded && ppl.Value is 1 or 2
            ? new HardeningCheckItem(
                "win.lsa.ppl",
                "LSA Credential Protection (RunAsPPL)",
                "PASS",
                "Local Security Authority runs in protected mode.",
                @"reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 1 /f",
                CanAutoRemediate: true,
                RollbackCommand: @"reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 0 /f",
                RequiresRestart: true,
                PlainExplanation: "Prevents infostealers and malware from reading Windows passwords out of memory. Takes effect after a PC restart.")
            : new HardeningCheckItem(
                "win.lsa.ppl",
                "LSA Credential Protection (RunAsPPL)",
                "WARN",
                ppl.Succeeded
                    ? "LSA Protection is off."
                    : "Could not verify LSA Protection (registry key missing or unreadable).",
                @"reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 1 /f",
                CanAutoRemediate: true,
                RollbackCommand: @"reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 0 /f",
                RequiresRestart: true,
                PlainExplanation: "Prevents infostealers and malware from reading Windows passwords out of memory. Takes effect after a PC restart."));

        // 4. SMBv1 Server disabled
        var smb1 = readDword(@"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1");
        items.Add(!smb1.Succeeded
            ? new HardeningCheckItem(
                "win.smb1",
                "Legacy SMBv1 Network Protocol",
                "WARN",
                "Could not verify Legacy SMBv1 protocol state (registry key missing or unreadable).",
                "powershell -Command \"Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force\"",
                CanAutoRemediate: true,
                RollbackCommand: "powershell -Command \"Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force\"",
                PlainExplanation: "Disables an obsolete Windows file-sharing protocol commonly exploited by network worms and ransomware.")
            : smb1.Value == 1
                ? new HardeningCheckItem(
                    "win.smb1",
                    "Legacy SMBv1 Network Protocol",
                    "WARN",
                    "Outdated SMBv1 protocol is enabled.",
                    "powershell -Command \"Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force\"",
                    CanAutoRemediate: true,
                    RollbackCommand: "powershell -Command \"Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force\"",
                    PlainExplanation: "Disables an obsolete Windows file-sharing protocol commonly exploited by network worms and ransomware.")
                : new HardeningCheckItem(
                    "win.smb1",
                    "Legacy SMBv1 Network Protocol",
                    "PASS",
                    "Legacy SMBv1 protocol is disabled.",
                    "powershell -Command \"Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force\"",
                    CanAutoRemediate: true,
                    RollbackCommand: "powershell -Command \"Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force\"",
                    PlainExplanation: "Disables an obsolete Windows file-sharing protocol commonly exploited by network worms and ransomware."));

        // 5. Privacy Shield / LockTier Local DNS (must be a valid, enabled settings file at the
        // data directory actually used by the service/CLI, not merely any stale file existing).
        var privacyConfigured = privacyShieldActive();
        items.Add(privacyConfigured
            ? new HardeningCheckItem(
                "locktier.dns",
                "LockTier Privacy Shield DNS",
                "PASS",
                "Local Privacy Shield DNS configuration is active.",
                "Manage in the Privacy Shield tab.",
                PlainExplanation: "Encrypts DNS queries via DoH and blocks ad, tracker, and phishing domains locally before connections open.")
            : new HardeningCheckItem(
                "locktier.dns",
                "LockTier Privacy Shield DNS",
                "WARN",
                "Privacy Shield DNS configuration is missing, disabled, or unreadable.",
                "Open the Privacy Shield tab in LockTier and switch it On.",
                PlainExplanation: "Encrypts DNS queries via DoH and blocks ad, tracker, and phishing domains locally before connections open."));

        return items;
    }

    internal static bool IsPrivacyShieldConfigured(string? dataDirOverride)
    {
        var candidates = new List<string>(2);
        if (!string.IsNullOrWhiteSpace(dataDirOverride))
        {
            candidates.Add(Path.Combine(dataDirOverride.Trim(), "privacy-shield.json"));
        }
        else
        {
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(localAppData))
            {
                candidates.Add(Path.Combine(localAppData, "LockTier", "privacy-shield.json"));
            }

            if (OperatingSystem.IsWindows())
            {
                var commonData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                if (!string.IsNullOrWhiteSpace(commonData))
                {
                    candidates.Add(Path.Combine(commonData, "LockTier", "privacy-shield.json"));
                }
            }
        }

        foreach (var candidate in candidates)
        {
            if (IsPrivacyShieldEnabledFile(candidate))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool IsPrivacyShieldEnabledFile(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return false;
            }

            var info = new FileInfo(path);
            if (info.Length is <= 0 or > 256 * 1024)
            {
                return false;
            }

            using var doc = JsonDocument.Parse(
                File.ReadAllText(path),
                new JsonDocumentOptions { MaxDepth = 16 });
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            foreach (var property in doc.RootElement.EnumerateObject())
            {
                if (string.Equals(property.Name, "enabled", StringComparison.OrdinalIgnoreCase) &&
                    property.Value.ValueKind == JsonValueKind.True)
                {
                    return true;
                }
            }

            return false;
        }
        catch (Exception exception) when (exception is
                     IOException or UnauthorizedAccessException or JsonException or NotSupportedException)
        {
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static WindowsRegistryRead ReadWindowsDword(string subKeyPath, string valueName)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(subKeyPath, writable: false);
            if (key is null)
            {
                return new WindowsRegistryRead(false, null);
            }

            return key.GetValue(valueName) is int value
                ? new WindowsRegistryRead(true, value)
                : new WindowsRegistryRead(true, null);
        }
        catch (Exception exception) when (exception is
                     SecurityException or UnauthorizedAccessException or IOException)
        {
            return new WindowsRegistryRead(false, null);
        }
    }

    private static List<HardeningCheckItem> RunLinuxAudit()
    {
        var items = new List<HardeningCheckItem>();

        var ufw = TryRunOutput(ResolveExistingTool("/usr/sbin/ufw", "/usr/bin/ufw", "/sbin/ufw", "/bin/ufw"), "status");
        var nft = string.IsNullOrWhiteSpace(ufw) ? TryRunOutput(ResolveExistingTool("/usr/sbin/nft", "/usr/bin/nft", "/sbin/nft", "/bin/nft"), "list ruleset") : null;
        var fwActive = (!string.IsNullOrWhiteSpace(ufw) && ufw.Contains("Status: active", StringComparison.OrdinalIgnoreCase)) ||
                       (!string.IsNullOrWhiteSpace(nft) && nft.Contains("chain ", StringComparison.OrdinalIgnoreCase));
        items.Add(fwActive
            ? new HardeningCheckItem("linux.firewall", "Host Firewall (ufw / nftables)", "PASS", "Active host firewall rules detected.", "None required.")
            : new HardeningCheckItem("linux.firewall", "Host Firewall (ufw / nftables)", "WARN", "Could not confirm active ufw/nftables rules (may require root).", "Verify with `sudo ufw status` or `sudo nft list ruleset`."));

        var sshdConfig = File.Exists("/etc/ssh/sshd_config") ? File.ReadAllText("/etc/ssh/sshd_config") : string.Empty;
        var rootLoginAllowed = sshdConfig.Contains("PermitRootLogin yes", StringComparison.OrdinalIgnoreCase);
        items.Add(rootLoginAllowed
            ? new HardeningCheckItem("linux.sshd.root", "SSH Root Login", "WARN", "PermitRootLogin yes found in /etc/ssh/sshd_config.", "Set `PermitRootLogin no` and restart sshd.")
            : new HardeningCheckItem("linux.sshd.root", "SSH Root Login", "PASS", "SSH root login is not explicitly enabled.", "None required."));

        var daemonActive = string.Equals(TryRunOutput(ResolveExistingTool("/usr/bin/systemctl", "/bin/systemctl"), "is-active locktierd")?.Trim(), "active", StringComparison.OrdinalIgnoreCase);
        items.Add(daemonActive
            ? new HardeningCheckItem("locktier.daemon", "LockTier Systemd Daemon (locktierd)", "PASS", "locktierd service is active.", "None required.")
            : new HardeningCheckItem("locktier.daemon", "LockTier Systemd Daemon (locktierd)", "WARN", "locktierd is not active.", "Start with `sudo systemctl enable --now locktierd`."));

        return items;
    }

    private static List<HardeningCheckItem> RunMacOsAudit()
    {
        var items = new List<HardeningCheckItem>();

        var alfw = TryRunOutput("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate");
        var fwOn = !string.IsNullOrWhiteSpace(alfw) && alfw.Contains("enabled", StringComparison.OrdinalIgnoreCase);
        items.Add(fwOn
            ? new HardeningCheckItem("macos.firewall", "macOS Application Firewall", "PASS", "Application Firewall is enabled.", "None required.")
            : new HardeningCheckItem("macos.firewall", "macOS Application Firewall", "WARN", "macOS Application Firewall appears off.", "Enable in System Settings -> Network -> Firewall."));

        var spctl = TryRunOutput(ResolveExistingTool("/usr/sbin/spctl", "/sbin/spctl"), "--status");
        var gkOn = !string.IsNullOrWhiteSpace(spctl) && spctl.Contains("assessments enabled", StringComparison.OrdinalIgnoreCase);
        items.Add(gkOn
            ? new HardeningCheckItem("macos.gatekeeper", "Gatekeeper", "PASS", "Gatekeeper assessments are enabled.", "None required.")
            : new HardeningCheckItem("macos.gatekeeper", "Gatekeeper", "WARN", "Gatekeeper assessments are disabled.", "Re-enable with `sudo spctl --master-enable`."));

        var sip = TryRunOutput(ResolveExistingTool("/usr/bin/csrutil", "/usr/sbin/csrutil"), "status");
        var sipOn = !string.IsNullOrWhiteSpace(sip) && sip.Contains("enabled", StringComparison.OrdinalIgnoreCase);
        items.Add(sipOn
            ? new HardeningCheckItem("macos.sip", "System Integrity Protection (SIP)", "PASS", "SIP is enabled.", "None required.")
            : new HardeningCheckItem("macos.sip", "System Integrity Protection (SIP)", "WARN", "SIP does not appear enabled.", "Re-enable SIP from macOS Recovery (`csrutil enable`)."));

        var fv = TryRunOutput(ResolveExistingTool("/usr/bin/fdesetup", "/usr/sbin/fdesetup"), "status");
        var fvOn = !string.IsNullOrWhiteSpace(fv) && fv.Contains("FileVault is On", StringComparison.OrdinalIgnoreCase);
        items.Add(fvOn
            ? new HardeningCheckItem("macos.filevault", "FileVault Disk Encryption", "PASS", "FileVault is On.", "None required.")
            : new HardeningCheckItem("macos.filevault", "FileVault Disk Encryption", "WARN", "FileVault is Off.", "Enable FileVault in System Settings -> Privacy & Security."));

        return items;
    }

    private static string? TryRunOutput(string fileName, string arguments) =>
        TryRunOutput(fileName, arguments, TimeSpan.FromSeconds(2));

    internal static string? TryRunOutput(string fileName, string arguments, TimeSpan timeout)
    {
        try
        {
            using var proc = new Process();
            proc.StartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            if (!proc.Start())
            {
                return null;
            }

            // Read asynchronously so a child that never closes stdout/stderr cannot block the
            // audit beyond the bounded waiter; kill the process tree on timeout.
            var stdoutTask = proc.StandardOutput.ReadToEndAsync();
            var stderrTask = proc.StandardError.ReadToEndAsync();
            var waitMs = (int)Math.Clamp(timeout.TotalMilliseconds, 100, 60_000);
            if (!proc.WaitForExit(waitMs))
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch (Exception exception) when (exception is InvalidOperationException or System.ComponentModel.Win32Exception)
                {
                }

                try
                {
                    Task.WaitAll([stdoutTask, stderrTask], 500);
                }
                catch (AggregateException)
                {
                }

                return null;
            }

            try
            {
                Task.WaitAll([stdoutTask, stderrTask], 1500);
            }
            catch (AggregateException)
            {
            }

            var stdout = stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result : string.Empty;
            var stderr = stderrTask.IsCompletedSuccessfully ? stderrTask.Result : string.Empty;
            return string.IsNullOrWhiteSpace(stdout) ? stderr : stdout;
        }
        catch
        {
            return null;
        }
    }
}
