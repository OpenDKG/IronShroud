// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Runtime.Versioning;
using Microsoft.Win32;

namespace Ironshroud.Presentation;

public sealed record HardeningCheckItem(
    string Id,
    string Title,
    string Status,
    string Detail,
    string Remediation,
    bool CanAutoRemediate = false,
    string? RollbackCommand = null);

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
    string? RollbackCommand = null);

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
            return id switch
            {
                "win.defender.cfa" => RunRemediationCommand(
                    id,
                    "powershell.exe",
                    "-NoProfile -NonInteractive -Command \"Set-MpPreference -EnableControlledFolderAccess Enabled\"",
                    "Enabled Windows Defender Controlled Folder Access.",
                    "powershell -Command \"Set-MpPreference -EnableControlledFolderAccess Disabled\""),
                "win.smb1" => RunRemediationCommand(
                    id,
                    "powershell.exe",
                    "-NoProfile -NonInteractive -Command \"Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force\"",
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
                    "ufw",
                    "--force enable",
                    "Enabled Linux UFW host firewall.",
                    "sudo ufw disable"),
                "ironshroud.daemon" => RunRemediationCommand(
                    id,
                    "systemctl",
                    "enable --now ironshroudd",
                    "Enabled and started ironshroudd systemd service.",
                    "sudo systemctl disable --now ironshroudd"),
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
                    "spctl",
                    "--master-enable",
                    "Enabled macOS Gatekeeper assessments.",
                    "sudo spctl --master-disable"),
                _ => new HardeningRemediationResult(id, false, $"Check '{id}' requires manual remediation (not auto-applied for safety)."),
            };
        }

        return new HardeningRemediationResult(id, false, "Safe auto-remediation is not supported on this OS.");
    }

    private static HardeningRemediationResult RunRemediationCommand(
        string checkId,
        string fileName,
        string arguments,
        string successMessage,
        string rollbackCommand)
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
                return new HardeningRemediationResult(checkId, false, $"Failed to start {fileName}.", rollbackCommand);
            }

            var stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit(10_000);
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
    private static List<HardeningCheckItem> RunWindowsAudit()
    {
        var items = new List<HardeningCheckItem>();

        // 1. Windows Defender Real-Time Protection
        var rtpDisabled = ReadDword(@"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring");
        items.Add(rtpDisabled == 1
            ? new HardeningCheckItem("win.defender.rtp", "Windows Defender Real-Time Protection", "WARN", "Real-Time Protection appears disabled.", "Enable Real-Time Protection in Windows Security -> Virus & threat protection.")
            : new HardeningCheckItem("win.defender.rtp", "Windows Defender Real-Time Protection", "PASS", "Real-Time Protection is not disabled by policy.", "Keep Defender Real-Time Protection active alongside IronShroud."));

        // 2. Controlled Folder Access (Ransomware Protection)
        var cfa = ReadDword(@"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access", "EnableControlledFolderAccess");
        items.Add(cfa == 1
            ? new HardeningCheckItem("win.defender.cfa", "Controlled Folder Access", "PASS", "Windows Defender Controlled Folder Access is enabled (Block mode).", "None required.", CanAutoRemediate: true, RollbackCommand: "powershell -Command \"Set-MpPreference -EnableControlledFolderAccess Disabled\"")
            : new HardeningCheckItem("win.defender.cfa", "Controlled Folder Access", "WARN", "Controlled Folder Access is not enabled.", "Enable via `ironshroud harden --apply win.defender.cfa` or Windows Security -> Ransomware protection.", CanAutoRemediate: true, RollbackCommand: "powershell -Command \"Set-MpPreference -EnableControlledFolderAccess Disabled\""));

        // 3. LSA Protection (RunAsPPL)
        var ppl = ReadDword(@"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL");
        items.Add(ppl is 1 or 2
            ? new HardeningCheckItem("win.lsa.ppl", "LSA Protection (RunAsPPL)", "PASS", "Local Security Authority runs as Protected Process Light.", "None required.")
            : new HardeningCheckItem("win.lsa.ppl", "LSA Protection (RunAsPPL)", "WARN", "LSA Protection is not enabled.", "Enable Local Security Authority protection in Windows Security -> Core isolation."));

        // 4. SMBv1 Server disabled
        var smb1 = ReadDword(@"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1");
        items.Add(smb1 == 1
            ? new HardeningCheckItem("win.smb1", "SMBv1 Protocol", "WARN", "Legacy SMBv1 server protocol is enabled.", "Disable via `ironshroud harden --apply win.smb1`.", CanAutoRemediate: true, RollbackCommand: "powershell -Command \"Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force\"")
            : new HardeningCheckItem("win.smb1", "SMBv1 Protocol", "PASS", "Legacy SMBv1 server is disabled or absent.", "None required.", CanAutoRemediate: true, RollbackCommand: "powershell -Command \"Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force\""));

        // 5. Privacy Shield / IronShroud Local DNS
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var privacyJson = Path.Combine(localAppData, "Ironshroud", "privacy-shield.json");
        var privacyConfigured = File.Exists(privacyJson);
        items.Add(privacyConfigured
            ? new HardeningCheckItem("ironshroud.dns", "IronShroud Privacy Shield DNS", "PASS", "Local Privacy Shield configuration is present.", "None required.")
            : new HardeningCheckItem("ironshroud.dns", "IronShroud Privacy Shield DNS", "WARN", "Privacy Shield configuration not found.", "Enable Privacy Shield in IronShroud Desktop or CLI."));

        return items;
    }

    private static List<HardeningCheckItem> RunLinuxAudit()
    {
        var items = new List<HardeningCheckItem>();

        var ufw = TryRunOutput("ufw", "status");
        var nft = string.IsNullOrWhiteSpace(ufw) ? TryRunOutput("nft", "list ruleset") : null;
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

        var daemonActive = string.Equals(TryRunOutput("systemctl", "is-active ironshroudd")?.Trim(), "active", StringComparison.OrdinalIgnoreCase);
        items.Add(daemonActive
            ? new HardeningCheckItem("ironshroud.daemon", "IronShroud Systemd Daemon (ironshroudd)", "PASS", "ironshroudd service is active.", "None required.")
            : new HardeningCheckItem("ironshroud.daemon", "IronShroud Systemd Daemon (ironshroudd)", "WARN", "ironshroudd is not active.", "Start with `sudo systemctl enable --now ironshroudd`."));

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

        var spctl = TryRunOutput("spctl", "--status");
        var gkOn = !string.IsNullOrWhiteSpace(spctl) && spctl.Contains("assessments enabled", StringComparison.OrdinalIgnoreCase);
        items.Add(gkOn
            ? new HardeningCheckItem("macos.gatekeeper", "Gatekeeper", "PASS", "Gatekeeper assessments are enabled.", "None required.")
            : new HardeningCheckItem("macos.gatekeeper", "Gatekeeper", "WARN", "Gatekeeper assessments are disabled.", "Re-enable with `sudo spctl --master-enable`."));

        var sip = TryRunOutput("csrutil", "status");
        var sipOn = !string.IsNullOrWhiteSpace(sip) && sip.Contains("enabled", StringComparison.OrdinalIgnoreCase);
        items.Add(sipOn
            ? new HardeningCheckItem("macos.sip", "System Integrity Protection (SIP)", "PASS", "SIP is enabled.", "None required.")
            : new HardeningCheckItem("macos.sip", "System Integrity Protection (SIP)", "WARN", "SIP does not appear enabled.", "Re-enable SIP from macOS Recovery (`csrutil enable`)."));

        var fv = TryRunOutput("fdesetup", "status");
        var fvOn = !string.IsNullOrWhiteSpace(fv) && fv.Contains("FileVault is On", StringComparison.OrdinalIgnoreCase);
        items.Add(fvOn
            ? new HardeningCheckItem("macos.filevault", "FileVault Disk Encryption", "PASS", "FileVault is On.", "None required.")
            : new HardeningCheckItem("macos.filevault", "FileVault Disk Encryption", "WARN", "FileVault is Off.", "Enable FileVault in System Settings -> Privacy & Security."));

        return items;
    }

    [SupportedOSPlatform("windows")]
    private static int? ReadDword(string subKeyPath, string valueName)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(subKeyPath, writable: false);
            var val = key?.GetValue(valueName);
            return val is int i ? i : null;
        }
        catch
        {
            return null;
        }
    }

    private static string? TryRunOutput(string fileName, string arguments)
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
            if (!proc.Start()) return null;
            var stdout = proc.StandardOutput.ReadToEnd();
            var stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit(2000);
            return string.IsNullOrWhiteSpace(stdout) ? stderr : stdout;
        }
        catch
        {
            return null;
        }
    }
}
