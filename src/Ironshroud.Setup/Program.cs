// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Threading;
using Ironshroud.Core;

namespace Ironshroud.Setup;

internal static class Program
{
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBox(nint hWnd, string text, string caption, uint type);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern nint FindWindow(string? className, string? windowName);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(nint hWnd, int cmdShow);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(nint hWnd);

    /// <summary>
    /// A global mutex keeps a second setup from running next to the first. On a shared or
    /// non-interactive account the mutex can exist with an ACL this process cannot open (seen on
    /// the CI runner: "Access to the path 'Global\IronshroudSetup.SingleInstance' is denied"), and an
    /// unhandled exception there would abort the installer. Fall back to a session-local guard so
    /// setup still runs, and say so on stderr.
    /// </summary>
    private static Mutex CreateSingleInstanceMutex(out bool created)
    {
        try
        {
            return new Mutex(initiallyOwned: true, @"Global\IronshroudSetup.SingleInstance", out created);
        }
        catch (UnauthorizedAccessException)
        {
            Console.Error.WriteLine(
                "IronShroud Setup: the global single-instance guard is not accessible from this account; " +
                "continuing with a session-local guard.");
            try
            {
                return new Mutex(initiallyOwned: true, @"Local\IronshroudSetup.SingleInstance", out created);
            }
            catch (UnauthorizedAccessException)
            {
                // A setup instance in this session owns the local mutex with an ACL this account
                // cannot open (seen when the CI runner starts two setup checks at once). Losing the
                // guard is better than aborting the check with an unhandled exception.
                Console.Error.WriteLine(
                    "IronShroud Setup: the session guard is not accessible either; continuing without a " +
                    "single-instance guard.");
                created = true;
                return new Mutex();
            }
        }
    }

    [STAThread]
    private static void Main(string[] args)
    {
        var options = SetupOptions.Parse(args);
        if (!string.IsNullOrWhiteSpace(options.ParseError))
        {
            if (options.Silent)
            {
                Console.Error.WriteLine("IronShroud Setup argument error: " + options.ParseError);
            }
            else
            {
                _ = MessageBox(nint.Zero, options.ParseError, "IronShroud Setup — Invalid Arguments", 0x00000010);
            }

            Environment.ExitCode = 2;
            return;
        }

        // A second setup instance used to run concurrently with the first, each making its own
        // multi-GB upgrade backup and fighting over the service. One instance only. In silent mode a
        // modal box would hang an unattended install (there is nobody to dismiss it), so the message
        // goes to stderr and the process exits instead of waiting.
        using var single = CreateSingleInstanceMutex(out var created);
        if (!created)
        {
            const string busy = "IronShroud Setup is already running. Wait for the current installation to finish; "
                                + "running a second copy duplicates the upgrade backup and can freeze the machine.";
            if (options.Silent)
            {
                Console.Error.WriteLine(busy);
            }
            else
            {
                var existingHwnd = FindWindow("IronshroudSetupModernWindow", null);
                if (existingHwnd != nint.Zero)
                {
                    _ = ShowWindow(existingHwnd, 9 /* SW_RESTORE */);
                    _ = SetForegroundWindow(existingHwnd);
                }

                _ = MessageBox(nint.Zero, busy, "IronShroud Setup", 0x00000040);
            }

            Environment.ExitCode = 3;
            return;
        }

        if (options.Silent)
        {
            if (options.Uninstall)
            {
                var uninstall = SetupInstaller
                    .UninstallAsync(options, progress: null, CancellationToken.None)
                    .GetAwaiter()
                    .GetResult();
                if (!uninstall.Success || uninstall.PartialSuccess)
                {
                    Console.Error.WriteLine(uninstall.Message);
                    if (!string.IsNullOrWhiteSpace(uninstall.Warning))
                    {
                        Console.Error.WriteLine(uninstall.Warning);
                    }
                }
                else
                {
                    Console.WriteLine(uninstall.Message);
                }

                Environment.ExitCode = uninstall.Success ? (uninstall.PartialSuccess ? 4 : 0) : 1;
                return;
            }

            if (!options.AcceptRisk)
            {
                Console.Error.WriteLine(
                    "IronShroud is a development build. Pass --accept-risk with --silent to confirm that you use it at your own risk. "
                    + "Modes: --complete (default), --light (core without AI agents), --optional (pick with --with-*/--no-*). "
                    + "Blackbox threat sharing is opt-in (--enable-automatic-threat-sharing, --allow-manual-threat-sharing).");
                Environment.ExitCode = 2;
                return;
            }

            var result = SetupInstaller
                .InstallAsync(options, progress: null, CancellationToken.None)
                .GetAwaiter()
                .GetResult();
            if (result.Success && (!string.IsNullOrWhiteSpace(options.LicenseFilePath) || !string.IsNullOrWhiteSpace(options.PolicyFilePath)))
            {
                var mdmError = ProvisionEnterpriseMdmFiles(options);
                if (!string.IsNullOrWhiteSpace(mdmError))
                {
                    Console.Error.WriteLine("IronShroud Enterprise MDM provisioning failed: " + mdmError);
                    Environment.ExitCode = 1;
                    return;
                }
            }
            if (!result.Success || result.PartialSuccess)
            {
                // Write the reason / partial-success warnings and the tail of the log so automated callers see what stopped optional steps.
                Console.Error.WriteLine((result.Success ? "IronShroud setup partial success: " : "IronShroud setup failed: ") + result.Message);
                if (!string.IsNullOrWhiteSpace(result.Warning))
                {
                    Console.Error.WriteLine(result.Warning);
                }

                foreach (var line in result.Log.TakeLast(20))
                {
                    Console.Error.WriteLine("  " + line);
                }
            }

            Environment.ExitCode = !result.Success ? 1 : result.PartialSuccess ? 4 : 0;
            return;
        }

        using var window = new SetupNativeWindow(options);
        Environment.ExitCode = window.Run();
    }

    private static string? ProvisionEnterpriseMdmFiles(SetupOptions options)
    {
        try
        {
            var programDataDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Ironshroud");
            Directory.CreateDirectory(programDataDir);

            if (!string.IsNullOrWhiteSpace(options.LicenseFilePath))
            {
                var rawKey = File.ReadAllText(options.LicenseFilePath, Encoding.UTF8).Trim();
                var verified = IronshroudLicenseVerifier.Verify(rawKey);
                if (!verified.IsValid)
                {
                    return $"Supplied license file failed offline ECDSA verification: {verified.StatusMessage}";
                }

                var destLicense = Path.Combine(programDataDir, "license.key");
                var tmpLicense = destLicense + ".tmp-" + Guid.NewGuid().ToString("N");
                File.WriteAllText(tmpLicense, rawKey + Environment.NewLine, Encoding.UTF8);
                File.Move(tmpLicense, destLicense, overwrite: true);
            }

            if (!string.IsNullOrWhiteSpace(options.PolicyFilePath))
            {
                var rawPolicy = File.ReadAllText(options.PolicyFilePath, Encoding.UTF8);
                using (JsonDocument.Parse(rawPolicy)) { }

                var destPolicy = Path.Combine(programDataDir, "managed-policy.json");
                var tmpPolicy = destPolicy + ".tmp-" + Guid.NewGuid().ToString("N");
                File.WriteAllText(tmpPolicy, rawPolicy, Encoding.UTF8);
                File.Move(tmpPolicy, destPolicy, overwrite: true);
            }

            return null;
        }
        catch (Exception ex)
        {
            return ex.Message;
        }
    }
}
