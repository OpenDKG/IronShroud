// SPDX-License-Identifier: GPL-3.0-or-later
using System.Reflection;
using System.Runtime.InteropServices;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

public sealed class OptionalModuleInstallerTests
{
    [Fact]
    public void Blackbox_script_checks_vcpp_runtime_before_choosing_oxigraph_backend()
    {
        var installer = new OptionalModuleInstaller();
        var build = typeof(OptionalModuleInstaller).GetMethod(
            "BuildBlackboxScript",
            BindingFlags.NonPublic | BindingFlags.Instance)!;
        var script = (string)build.Invoke(installer, null)!;

        Assert.Contains("vcruntime140.dll", script, StringComparison.Ordinal);
        Assert.Contains("msvcp140.dll", script, StringComparison.Ordinal);
        Assert.Contains("-StoreBackend $storeBackend", script, StringComparison.Ordinal);
        Assert.Contains("'auto'", script, StringComparison.Ordinal);
        Assert.DoesNotContain("oxigraph-worker", script, StringComparison.Ordinal);
    }

    [Fact]
    public void Store_backend_defaults_to_auto_when_vcpp_runtime_is_absent()
    {
        Assert.Equal("oxigraph", OptionalModuleInstaller.SelectBlackboxStoreBackend(hasVcRuntime: true));
        Assert.Equal("auto", OptionalModuleInstaller.SelectBlackboxStoreBackend(hasVcRuntime: false));
    }

    [Fact]
    public void Resolve_npm_executable_finds_path_or_standard_node_locations_and_null_when_missing()
    {
        Assert.Null(OptionalModuleInstaller.ResolveNpmExecutable(
            pathVariable: @"C:\Windows\System32",
            fileExists: _ => false,
            programFiles: @"C:\Program Files",
            programFilesX86: @"C:\Program Files (x86)",
            localAppData: @"C:\Users\test\AppData\Local"));

        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        const string standardNpm = @"C:\Program Files\nodejs\npm.cmd";
        Assert.Equal(
            standardNpm,
            OptionalModuleInstaller.ResolveNpmExecutable(
                pathVariable: @"C:\Windows\System32",
                fileExists: p => string.Equals(p, standardNpm, StringComparison.OrdinalIgnoreCase),
                programFiles: @"C:\Program Files",
                programFilesX86: @"C:\Program Files (x86)",
                localAppData: @"C:\Users\test\AppData\Local"));

        var preamble = OptionalModuleInstaller.BuildNodePathPreamble(
            pathVariable: @"C:\Windows\System32",
            fileExists: p => string.Equals(p, standardNpm, StringComparison.OrdinalIgnoreCase),
            programFiles: @"C:\Program Files",
            programFilesX86: @"C:\Program Files (x86)",
            localAppData: @"C:\Users\test\AppData\Local");
        Assert.Equal(@"$env:PATH = 'C:\Program Files\nodejs;' + $env:PATH", preamble);
    }

    [Fact]
    public void Dkg_script_checks_npm_prerequisite_before_invoking_npm_ci()
    {
        var installer = new OptionalModuleInstaller();
        var build = typeof(OptionalModuleInstaller).GetMethod(
            "BuildDkgScript",
            BindingFlags.NonPublic | BindingFlags.Instance)!;
        var script = (string)build.Invoke(installer, null)!;

        Assert.Contains("Get-Command npm", script, StringComparison.Ordinal);
        Assert.Contains("DKG prerequisite missing: npm", script, StringComparison.Ordinal);
    }

    [Fact]
    public void PowerShell_resolution_prefers_pwsh_7_over_windows_powershell()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        const string standardPwsh = @"C:\Program Files\PowerShell\7\pwsh.exe";
        const string fallback = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        Assert.Equal(
            standardPwsh,
            OptionalModuleInstaller.ResolvePowerShellExecutable(
                pathVariable: @"C:\Program Files\PowerShell\7;C:\Windows\System32\WindowsPowerShell\v1.0",
                fileExists: p => string.Equals(p, standardPwsh, StringComparison.OrdinalIgnoreCase),
                programFiles: @"C:\Program Files",
                systemDirectory: @"C:\Windows\System32"));

        Assert.Equal(
            fallback,
            OptionalModuleInstaller.ResolvePowerShellExecutable(
                pathVariable: @"C:\Windows\System32",
                fileExists: _ => false,
                programFiles: @"C:\Program Files",
                systemDirectory: @"C:\Windows\System32"));
    }

    [Fact]
    public void PowerShell_resolution_ignores_user_writable_path_hijack()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        const string maliciousPwsh = @"C:\Users\victim\AppData\Local\Microsoft\WindowsApps\pwsh.exe";
        const string maliciousCmd = @"C:\Users\victim\AppData\Local\Microsoft\WindowsApps\pwsh.cmd";
        const string fallback = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

        var resolved = OptionalModuleInstaller.ResolvePowerShellExecutable(
            pathVariable: @"C:\Users\victim\AppData\Local\Microsoft\WindowsApps;C:\Windows\System32",
            fileExists: p => string.Equals(p, maliciousPwsh, StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(p, maliciousCmd, StringComparison.OrdinalIgnoreCase),
            programFiles: @"C:\Program Files",
            systemDirectory: @"C:\Windows\System32");

        Assert.Equal(fallback, resolved);
        Assert.DoesNotContain("WindowsApps", resolved, StringComparison.OrdinalIgnoreCase);

        var resolvedWithTrustedPwsh = OptionalModuleInstaller.ResolvePowerShellExecutable(
            pathVariable: @"C:\Users\victim\AppData\Local\Microsoft\WindowsApps;C:\Windows\System32",
            fileExists: p => string.Equals(p, maliciousPwsh, StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(p, @"C:\Program Files\PowerShell\7\pwsh.exe", StringComparison.OrdinalIgnoreCase),
            programFiles: @"C:\Program Files",
            systemDirectory: @"C:\Windows\System32");
        Assert.Equal(@"C:\Program Files\PowerShell\7\pwsh.exe", resolvedWithTrustedPwsh);
    }

    [Fact]
    public void Installer_scripts_guard_native_stderr_against_ps51_terminating_errors_and_crlf_drift()
    {
        var installer = new OptionalModuleInstaller();
        var buildDkg = typeof(OptionalModuleInstaller).GetMethod(
            "BuildDkgScript",
            BindingFlags.NonPublic | BindingFlags.Instance)!;
        var buildBlackbox = typeof(OptionalModuleInstaller).GetMethod(
            "BuildBlackboxScript",
            BindingFlags.NonPublic | BindingFlags.Instance)!;

        var dkgScript = (string)buildDkg.Invoke(installer, null)!;
        var blackboxScript = (string)buildBlackbox.Invoke(installer, null)!;

        Assert.Contains("$ErrorActionPreference = 'Continue'", dkgScript, StringComparison.Ordinal);
        Assert.DoesNotContain("*> $null", blackboxScript, StringComparison.Ordinal);
        Assert.Contains("-c core.autocrlf=false", blackboxScript, StringComparison.Ordinal);
        Assert.Contains("$ErrorActionPreference = 'Continue'", blackboxScript, StringComparison.Ordinal);
    }

    [Fact]
    public void Blackbox_script_switches_to_continue_before_vendor_installer_and_wraps_try()
    {
        var installer = new OptionalModuleInstaller();
        var buildBlackbox = typeof(OptionalModuleInstaller).GetMethod(
            "BuildBlackboxScript",
            BindingFlags.NonPublic | BindingFlags.Instance)!;

        var script = ((string)buildBlackbox.Invoke(installer, null)!)
            .Replace("\r\n", "\n", StringComparison.Ordinal);

        var continueIndex = script.IndexOf("$ErrorActionPreference = 'Continue'\n$vendorExit = 0", StringComparison.Ordinal);
        var installerIndex = script.IndexOf("& $installer -StoreBackend $storeBackend", StringComparison.Ordinal);
        Assert.True(continueIndex >= 0, "Expected $ErrorActionPreference = 'Continue' immediately before vendor installer try block.");
        Assert.True(installerIndex > continueIndex);
        Assert.Contains("try {\n  & $installer -StoreBackend $storeBackend", script, StringComparison.Ordinal);
    }

    [Fact]
    public void Blackbox_script_installs_python_packages_only_from_the_hash_lock()
    {
        var buildBlackbox = typeof(OptionalModuleInstaller).GetMethod(
            "BuildBlackboxScript",
            BindingFlags.NonPublic | BindingFlags.Instance)!;
        var script = (string)buildBlackbox.Invoke(new OptionalModuleInstaller(), null)!;

        var installs = script.Split('\n')
            .Where(line => line.Contains("-m pip install", StringComparison.Ordinal))
            .Select(line => line.Trim())
            .ToArray();

        Assert.Equal(
            ["& $venv -m pip install --disable-pip-version-check --require-hashes --no-deps -r $requirements"],
            installs);
        Assert.Contains("$requirements = Join-Path $dir 'locktier-requirements.lock.txt'", script, StringComparison.Ordinal);
    }

    [Fact]
    public void Blackbox_dependency_repair_arguments_name_no_packages()
    {
        var arguments = OptionalModuleInstaller.BuildBlackboxPipArguments(@"C:\Users\a b\lock.txt");

        Assert.Equal(
            "-m pip install --disable-pip-version-check --quiet --require-hashes --no-deps -r \"C:\\Users\\a b\\lock.txt\"",
            arguments);
    }

    [Fact]
    public void Blackbox_requirements_are_exact_versions_with_hashes()
    {
        using var stream = typeof(OptionalModuleInstaller).Assembly
            .GetManifestResourceStream(OptionalModuleInstaller.BlackboxRequirementsResource);
        Assert.NotNull(stream);
        using var reader = new StreamReader(stream);
        var text = reader.ReadToEnd().Replace("\r\n", "\n", StringComparison.Ordinal)
            .Replace("\\\n", " ", StringComparison.Ordinal); // join continued lines

        var requirements = text.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(line => line.Trim())
            .Where(line => line.Length > 0 && !line.StartsWith('#'))
            .ToArray();

        Assert.All(requirements, line =>
        {
            Assert.Matches(@"^[a-z0-9-]+==[0-9][0-9a-z.]*( ;[^-]*)?\s+--hash=sha256:[0-9a-f]{64}", line);
        });
        var names = requirements.Select(line => line[..line.IndexOf("==", StringComparison.Ordinal)]).ToHashSet();
        foreach (var required in new[]
                 {
                     "cryptography", "cffi", "psutil", "fastapi", "uvicorn", "ruamel-yaml", "pyyaml",
                     "python-dotenv", "rich", "aiohttp", "pywin32",
                 })
        {
            Assert.Contains(required, names);
        }

        Assert.Single(requirements, line => line.StartsWith("pywin32==", StringComparison.Ordinal) &&
                                            line.Contains("sys_platform == 'win32'", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(true, Architecture.X64, true)]
    [InlineData(true, Architecture.Arm64, false)]
    [InlineData(false, Architecture.X64, false)]
    [InlineData(false, Architecture.Arm64, false)]
    public void Blackbox_dependency_repair_is_refused_only_on_intel_macs(
        bool isMacOS, Architecture architecture, bool refused)
    {
        var blocker = OptionalModuleInstaller.BlackboxRepairBlocker(isMacOS, architecture);

        Assert.Equal(refused ? OptionalModuleInstaller.IntelMacRepairUnavailableMessage : null, blocker);
    }

    [Fact]
    public void Intel_mac_limit_is_checked_before_pip_runs_and_documented()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "PRIVACY.md")))
        {
            directory = directory.Parent;
        }

        Assert.NotNull(directory);
        var source = File.ReadAllText(Path.Combine(directory.FullName, "src", "LockTier.Presentation", "OptionalModuleInstaller.cs"));
        var check = source.IndexOf("if (BlackboxRepairBlocker(", StringComparison.Ordinal);
        var run = source.IndexOf("BuildBlackboxPipArguments(BlackboxRequirementsPath)", StringComparison.Ordinal);
        Assert.True(check > 0 && check < run, "the Intel Mac check must come before the pip call");

        var readme = File.ReadAllText(Path.Combine(directory.FullName, "README.md"));
        Assert.Contains("**It does not do this on Intel Macs**", readme, StringComparison.Ordinal);
    }

    [Fact]
    public void Blackbox_dashboard_launcher_guards_null_stdio_for_pythonw()
    {
        Assert.Contains("if sys.stdout is None:", OptionalModuleInstaller.BlackboxDashboardLauncherCode, StringComparison.Ordinal);
        Assert.Contains("if sys.stderr is None:", OptionalModuleInstaller.BlackboxDashboardLauncherCode, StringComparison.Ordinal);
        Assert.Contains("os.devnull", OptionalModuleInstaller.BlackboxDashboardLauncherCode, StringComparison.Ordinal);
        Assert.Contains("CREATE_NO_WINDOW", OptionalModuleInstaller.BlackboxDashboardLauncherCode, StringComparison.Ordinal);
        Assert.Contains("STARTF_USESHOWWINDOW", OptionalModuleInstaller.BlackboxDashboardLauncherCode, StringComparison.Ordinal);
        Assert.Contains("subprocess.Popen.__init__", OptionalModuleInstaller.BlackboxDashboardLauncherCode, StringComparison.Ordinal);
        Assert.Contains("os.system", OptionalModuleInstaller.BlackboxDashboardLauncherCode, StringComparison.Ordinal);

        var installer = new OptionalModuleInstaller();
        var buildBlackbox = typeof(OptionalModuleInstaller).GetMethod(
            "BuildBlackboxScript",
            BindingFlags.NonPublic | BindingFlags.Instance)!;
        var script = (string)buildBlackbox.Invoke(installer, null)!;

        Assert.Contains("if sys.stdout is None:", script, StringComparison.Ordinal);
        Assert.Contains("if sys.stderr is None:", script, StringComparison.Ordinal);
        Assert.Contains("os.devnull", script, StringComparison.Ordinal);
        Assert.Contains("CREATE_NO_WINDOW", script, StringComparison.Ordinal);
        Assert.Contains("STARTF_USESHOWWINDOW", script, StringComparison.Ordinal);
    }

    [Fact]
    public void Should_upgrade_running_launcher_detects_outdated_script_and_matches_current()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "locktier-launcher-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var launcher = Path.Combine(tempDir, "start-dashboard.py");
            Assert.False(OptionalModuleInstaller.ShouldUpgradeRunningLauncher(launcher));

            File.WriteAllText(launcher, "from plugins.blackbox.dashboard import cmd_dashboard\n");
            Assert.True(OptionalModuleInstaller.ShouldUpgradeRunningLauncher(launcher));

            File.WriteAllText(launcher, OptionalModuleInstaller.BlackboxDashboardLauncherCode.Replace("\n", "\r\n", StringComparison.Ordinal));
            Assert.False(OptionalModuleInstaller.ShouldUpgradeRunningLauncher(launcher));
        }
        finally
        {
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch (IOException)
            {
            }
        }
    }

    [Fact]
    public void Dkg_scripts_pipe_twenty_four_blank_answers_to_init()
    {
        var (windows, unix) = BuildDkgScripts();

        Assert.Contains("1..24", windows, StringComparison.Ordinal);

        var printfLine = unix.Split('\n')
            .FirstOrDefault(line => line.TrimStart().StartsWith("printf", StringComparison.Ordinal));
        Assert.NotNull(printfLine);
        Assert.Equal(24, CountOccurrences(printfLine, "\\n"));
    }

    [Fact]
    public void Dkg_scripts_write_portable_fallback_config_and_guard_existence()
    {
        var (windows, unix) = BuildDkgScripts();

        foreach (var script in new[] { windows, unix })
        {
            Assert.Contains("locktier-edge-node", script, StringComparison.Ordinal);
            Assert.Contains("networkConfig", script, StringComparison.Ordinal);
            Assert.Contains("apiPort", script, StringComparison.Ordinal);
            Assert.Contains("9200", script, StringComparison.Ordinal);
            Assert.Contains("contextGraphs", script, StringComparison.Ordinal);
            Assert.Contains("auth", script, StringComparison.Ordinal);
        }

        Assert.Contains("Test-Path $configPath", windows, StringComparison.Ordinal);
        Assert.Contains("[ ! -f \"$configPath\" ]", unix, StringComparison.Ordinal);
    }

    [Fact]
    public void Dkg_scripts_validate_config_json_before_starting_node()
    {
        var (windows, unix) = BuildDkgScripts();

        var winInit = windows.IndexOf(" init --network", StringComparison.Ordinal);
        Assert.True(winInit >= 0, "Windows DKG script must run 'dkg init'.");
        var winJson = windows.IndexOf("ConvertFrom-Json", winInit, StringComparison.Ordinal);
        var winExit = windows.IndexOf("exit 1", winInit, StringComparison.Ordinal);
        var winStart = windows.IndexOf("Start-Process", StringComparison.Ordinal);
        Assert.True(winJson > winInit, "Windows script must validate config.json with ConvertFrom-Json after init.");
        Assert.True(winExit > winJson, "Windows script must exit non-zero when config.json is missing or invalid.");
        Assert.True(winExit < winStart, "Windows script must validate config.json before Start-Process.");

        var unixInit = unix.IndexOf(" init --network", StringComparison.Ordinal);
        Assert.True(unixInit >= 0, "Unix DKG script must run 'dkg init'.");
        var unixJson = unix.IndexOf("JSON.parse", unixInit, StringComparison.Ordinal);
        var unixExit = unix.IndexOf("exit 1", unixInit, StringComparison.Ordinal);
        var unixStart = unix.IndexOf("nohup \"$dkg\" start", StringComparison.Ordinal);
        Assert.True(unixJson > unixInit, "Unix script must validate config.json with JSON.parse after init.");
        Assert.True(unixExit > unixJson, "Unix script must exit non-zero when config.json is missing or invalid.");
        Assert.True(unixExit < unixStart, "Unix script must validate config.json before starting the node.");
    }

    [Fact]
    public void IsPinnedDkgVersionInstalledAt_compares_installed_package_version_to_pin()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "locktier-dkg-version-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var packageDir = Path.Combine(tempDir, "node_modules", "@origintrail-official", "dkg");
            Directory.CreateDirectory(packageDir);
            var packageJson = Path.Combine(packageDir, "package.json");

            File.WriteAllText(packageJson, "{\"version\":\"10.1.2\"}");
            Assert.True(InvokeIsPinnedDkgVersionInstalledAt(tempDir, "10.1.2"));

            File.WriteAllText(packageJson, "{\"version\":\"10.1.0\"}");
            Assert.False(InvokeIsPinnedDkgVersionInstalledAt(tempDir, "10.1.2"));

            File.Delete(packageJson);
            Assert.False(InvokeIsPinnedDkgVersionInstalledAt(tempDir, "10.1.2"));

            File.WriteAllText(packageJson, "{not-json");
            Assert.False(InvokeIsPinnedDkgVersionInstalledAt(tempDir, "10.1.2"));
        }
        finally
        {
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch (IOException)
            {
            }
        }
    }

    [Fact]
    public void LaunchDkg_requires_config_before_start_and_stop_markers_include_dkg_paths()
    {
        var source = ReadOptionalModuleInstallerSource();

        var launchIndex = source.IndexOf("private bool LaunchDkg()", StringComparison.Ordinal);
        Assert.True(launchIndex >= 0, "OptionalModuleInstaller must declare LaunchDkg.");
        var startIndex = source.IndexOf("Process.Start(startInfo)", launchIndex, StringComparison.Ordinal);
        var configCheckIndex = source.IndexOf("DkgHomeResolver.HasConfigFile(effectiveHome)", launchIndex, StringComparison.Ordinal);
        Assert.True(configCheckIndex > launchIndex, "LaunchDkg must check DkgHomeResolver.HasConfigFile(effectiveHome).");
        Assert.True(configCheckIndex < startIndex, "LaunchDkg must check config.json before Process.Start.");

        var stopIndex = source.IndexOf("public bool StopModuleProcesses", StringComparison.Ordinal);
        Assert.True(stopIndex >= 0, "OptionalModuleInstaller must declare StopModuleProcesses.");
        var repairIndex = source.IndexOf("public bool RepairLocalModules", stopIndex, StringComparison.Ordinal);
        var stopBody = repairIndex > stopIndex ? source[stopIndex..repairIndex] : source[stopIndex..];
        Assert.Contains("dkg-cli", stopBody, StringComparison.Ordinal);
        Assert.Contains("ResolveConfiguredDkg", stopBody, StringComparison.Ordinal);
    }

    private static (string Windows, string Unix) BuildDkgScripts()
    {
        var installer = new OptionalModuleInstaller();
        var buildWindows = typeof(OptionalModuleInstaller).GetMethod(
            "BuildDkgScript",
            BindingFlags.NonPublic | BindingFlags.Instance)!;
        var buildUnix = typeof(OptionalModuleInstaller).GetMethod(
            "BuildUnixDkgScript",
            BindingFlags.NonPublic | BindingFlags.Instance)!;

        var windows = ((string)buildWindows.Invoke(installer, null)!)
            .Replace("\r\n", "\n", StringComparison.Ordinal);
        var unix = ((string)buildUnix.Invoke(installer, null)!)
            .Replace("\r\n", "\n", StringComparison.Ordinal);

        return (windows, unix);
    }

    private static int CountOccurrences(string text, string value)
    {
        var count = 0;
        var index = 0;
        while ((index = text.IndexOf(value, index, StringComparison.Ordinal)) >= 0)
        {
            count++;
            index += value.Length;
        }

        return count;
    }

    private static bool InvokeIsPinnedDkgVersionInstalledAt(string dkgRoot, string pinnedVersion)
    {
        var method = typeof(OptionalModuleInstaller).GetMethod(
            "IsPinnedDkgVersionInstalledAt",
            BindingFlags.NonPublic | BindingFlags.Static);
        Assert.NotNull(method);

        var parameters = method.GetParameters();
        object?[] args;
        if (parameters.Length == 1)
        {
            args = new object?[] { dkgRoot };
        }
        else if (parameters.Length == 2)
        {
            var firstIsVersion = parameters[0].Name?.Contains("version", StringComparison.OrdinalIgnoreCase) == true;
            args = firstIsVersion
                ? new object?[] { pinnedVersion, dkgRoot }
                : new object?[] { dkgRoot, pinnedVersion };
        }
        else
        {
            throw new InvalidOperationException(
                $"Unexpected IsPinnedDkgVersionInstalledAt signature with {parameters.Length} parameters.");
        }

        return (bool)method.Invoke(null, args)!;
    }

    private static string ReadOptionalModuleInstallerSource()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "PRIVACY.md")))
        {
            directory = directory.Parent;
        }

        Assert.NotNull(directory);
        return File.ReadAllText(Path.Combine(
            directory.FullName,
            "src",
            "LockTier.Presentation",
            "OptionalModuleInstaller.cs"));
    }

    [Fact]
    public void Unix_node_discovery_includes_user_local_nodejs_and_homebrew_node22()
    {
        var source = ReadOptionalModuleInstallerSource();
        Assert.Contains("Path.Combine(userHome, \".local\", \"nodejs\", \"bin\")", source, StringComparison.Ordinal);
        Assert.Contains("/opt/homebrew/opt/node@22/bin", source, StringComparison.Ordinal);
        Assert.Contains("/usr/local/opt/node@22/bin", source, StringComparison.Ordinal);
    }

    [Fact]
    public void Blackbox_script_downloads_from_pinned_commit_url_with_retry_and_parses_cleanly()
    {
        var installer = new OptionalModuleInstaller();
        var build = typeof(OptionalModuleInstaller).GetMethod(
            "BuildBlackboxScript",
            BindingFlags.NonPublic | BindingFlags.Instance)!;
        var script = (string)build.Invoke(installer, null)!;

        Assert.Contains(
            "https://raw.githubusercontent.com/umanitek/agent-blackbox/6df9193f8ba1d0a7adb39701d67c59b560408f8d/scripts/blackbox-install.ps1",
            script,
            StringComparison.Ordinal);
        Assert.Contains("261122F5E879596E88D63C30D5D36D12B4E155986F83AA3EB83ADEB406E41179", script, StringComparison.Ordinal);
        Assert.Contains("3072", script, StringComparison.Ordinal);
        Assert.Contains("$ProgressPreference = 'SilentlyContinue'", script, StringComparison.Ordinal);
        Assert.Contains("git", script, StringComparison.Ordinal);
        Assert.DoesNotContain("https://blackbox-w.umanitek.ai", script, StringComparison.Ordinal);

        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var tempFile = Path.Combine(Path.GetTempPath(), $"locktier-bb-ast-{Guid.NewGuid():N}.ps1");
        try
        {
            File.WriteAllText(tempFile, script, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
            var startInfo = new System.Diagnostics.ProcessStartInfo(
                "powershell.exe",
                $"-NoProfile -NonInteractive -Command \"$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('{tempFile.Replace("'", "''", StringComparison.Ordinal)}', [ref]$null, [ref]$e); if ($e.Count -gt 0) {{ $e | ForEach-Object {{ Write-Error $_.Message }}; exit 1 }}\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var process = System.Diagnostics.Process.Start(startInfo)!;
            var stderr = process.StandardError.ReadToEnd();
            Assert.True(process.WaitForExit(15000), "PowerShell parser timed out");
            Assert.True(process.ExitCode == 0, $"PowerShell parse errors in BuildBlackboxScript: {stderr}");
        }
        finally
        {
            if (File.Exists(tempFile))
            {
                File.Delete(tempFile);
            }
        }
    }

    [Fact]
    public void Blackbox_script_retries_with_oxigraph_when_auto_backend_exits_nonzero()
    {
        var installer = new OptionalModuleInstaller();
        var build = typeof(OptionalModuleInstaller).GetMethod(
            "BuildBlackboxScript",
            BindingFlags.NonPublic | BindingFlags.Instance)!;
        var script = (string)build.Invoke(installer, null)!;

        Assert.Contains("& $installer -StoreBackend 'oxigraph'", script, StringComparison.Ordinal);
        Assert.Contains("blackbox-dashboard.log", OptionalModuleInstaller.BlackboxDashboardLauncherCode, StringComparison.Ordinal);
    }

    [Fact]
    public void BuildEffectivePath_preserves_custom_entries_without_duplicates_and_launchers_apply_it()
    {
        var sampleEntry = OperatingSystem.IsWindows() ? @"C:\custom\locktier-test-tool" : "/opt/locktier-test-tool";
        var merged = OptionalModuleInstaller.BuildEffectivePath(
            string.Join(Path.PathSeparator, sampleEntry, sampleEntry));

        var split = merged.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries);
        Assert.Single(split, item => string.Equals(item, sampleEntry, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal));

        var source = ReadOptionalModuleInstallerSource();
        var launchDkgStart = source.IndexOf("private bool LaunchDkg()", StringComparison.Ordinal);
        var launchBlackboxStart = source.IndexOf("private bool LaunchBlackboxDashboard()", StringComparison.Ordinal);
        Assert.True(launchDkgStart >= 0 && launchBlackboxStart > launchDkgStart);
        Assert.True(source.IndexOf("ApplyEffectivePath(startInfo)", launchDkgStart, StringComparison.Ordinal) < launchBlackboxStart);
        Assert.Contains("ApplyEffectivePath(startInfo)", source[launchBlackboxStart..], StringComparison.Ordinal);
        Assert.Contains("bool forceReinstall", source, StringComparison.Ordinal);
    }
}
