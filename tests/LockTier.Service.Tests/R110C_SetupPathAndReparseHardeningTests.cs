// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.IO;
using System.Reflection;
using LockTier.Presentation;
using LockTier.Setup;
using Xunit;

namespace LockTier.Service.Tests;

/// <summary>
/// R110-C hardened installer path validation and reparse-point containment tests.
/// </summary>
public sealed class R110C_SetupPathAndReparseHardeningTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r110c-{Guid.NewGuid():N}"));

    private readonly List<string> _junctions = [];

    public void Dispose()
    {
        foreach (var junction in _junctions.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                using var process = Process.Start(new ProcessStartInfo("cmd.exe", $"/c rmdir \"{junction}\"")
                {
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true,
                });
                process?.WaitForExit(15000);
            }
            catch (Exception ex) when (ex is IOException or System.ComponentModel.Win32Exception)
            {
            }
        }

        try
        {
            if (_tempDir.Exists)
            {
                _tempDir.Delete(recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static bool TryRunMklink(string arguments)
    {
        using var process = Process.Start(new ProcessStartInfo("cmd.exe", "/c mklink " + arguments)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        })!;
        process.WaitForExit(15000);
        return process.ExitCode == 0;
    }

    private string CreateJunction(string link, string target) =>
        PrepareJunction(link, target).Link;

    private (string Link, string Target) PrepareJunction(string link, string target)
    {
        Directory.CreateDirectory(target);
        var linkParent = Path.GetDirectoryName(link);
        if (!string.IsNullOrWhiteSpace(linkParent))
        {
            Directory.CreateDirectory(linkParent);
        }

        Assert.True(TryRunMklink($"/J \"{link}\" \"{target}\""), $"mklink /J failed for '{link}' -> '{target}'");
        _junctions.Add(link);
        return (link, target);
    }

    [Theory]
    [InlineData(@"\\attacker\share\LockTier")]
    [InlineData(@"\\?\C:\LockTier")]
    [InlineData(@"\\.\C:\LockTier")]
    [InlineData(@"C:\Windows\System32\LockTier")]
    [InlineData(@"C:\Windows.\System32\LockTier")]
    [InlineData(@"C:\")]
    [InlineData(@"C:\Apps\LockTier:stream")]
    public void R110C_SetupOptions_rejects_unsafe_install_dir(string unsafeDir)
    {
        var inline = SetupOptions.Parse(["--silent", "--accept-risk", "--full", $"--install-dir={unsafeDir}"]);
        Assert.False(string.IsNullOrWhiteSpace(inline.ParseError),
            $"--install-dir={unsafeDir} was accepted without a parse error.");

        var separate = SetupOptions.Parse(["--silent", "--accept-risk", "--full", "--install-dir", unsafeDir]);
        Assert.False(string.IsNullOrWhiteSpace(separate.ParseError),
            $"--install-dir {unsafeDir} was accepted without a parse error.");
    }

    [Fact]
    public void R110C_SetupOptions_accepts_safe_local_install_dir()
    {
        var safeDir = Path.Combine(_tempDir.FullName, "Apps", "LockTier");
        var options = SetupOptions.Parse(["--silent", "--accept-risk", "--full", "--install-dir", safeDir]);

        Assert.Null(options.ParseError);
        Assert.Equal(safeDir, options.InstallDir);
    }

    [Fact]
    public void R110C_NormalizeChosenInstallDir_rejects_drive_root_system_and_alias_paths()
    {
        var driveRoot = Path.GetPathRoot(_tempDir.FullName)!;
        var windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        Assert.False(string.IsNullOrWhiteSpace(windowsDir));

        string[] unsafeCandidates =
        [
            driveRoot,
            windowsDir,
            Path.Combine(windowsDir, "System32"),
            windowsDir.TrimEnd(Path.DirectorySeparatorChar) + ".\\System32",
            Path.Combine(_tempDir.FullName, "Apps", "LockTier:stream"),
            Path.Combine(_tempDir.FullName, "Apps", "CON"),
        ];

        foreach (var candidate in unsafeCandidates)
        {
            var normalized = SetupInstaller.NormalizeChosenInstallDir(candidate, out var error);
            Assert.True(normalized is null, $"Unsafe folder '{candidate}' normalized to '{normalized}'.");
            Assert.False(string.IsNullOrWhiteSpace(error), $"Unsafe folder '{candidate}' produced no error.");
        }

        var parentApps = Path.Combine(_tempDir.FullName, "SafeApps");
        Directory.CreateDirectory(parentApps);
        var safe = SetupInstaller.NormalizeChosenInstallDir(parentApps, out var safeError);
        Assert.Null(safeError);
        Assert.Equal(Path.Combine(parentApps, "LockTier"), safe);
    }

    [Fact]
    public void R110C_LocalAppData_junction_is_not_followed_by_ApplyLocalShieldDefaults()
    {
        var localRoot = Path.Combine(_tempDir.FullName, "LocalAppData");
        Directory.CreateDirectory(localRoot);
        var victim = Path.Combine(_tempDir.FullName, "VictimLocalData");
        var junction = CreateJunction(Path.Combine(localRoot, "LockTier"), victim);

        var reports = new List<string>();
        var options = SetupOptions.Parse(["--slim"]);
        SetupDefaults.ApplyLocalShieldDefaults(options, reports.Add, localRoot);

        Assert.Empty(Directory.EnumerateFileSystemEntries(victim));
        Assert.Contains(reports, line =>
            line.Contains("junction", StringComparison.OrdinalIgnoreCase) ||
            line.Contains("symbolic link", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void R110C_WriteProfile_does_not_write_through_a_junction_directory()
    {
        var localRoot = Path.Combine(_tempDir.FullName, "ProfileLocal");
        Directory.CreateDirectory(localRoot);
        var victim = Path.Combine(_tempDir.FullName, "VictimProfileTarget");
        CreateJunction(Path.Combine(localRoot, "LockTier"), victim);

        var writeProfile = typeof(SetupDefaults).GetMethod(
            "WriteProfile",
            BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Static,
            binder: null,
            types: [typeof(Dictionary<string, object?>), typeof(string)],
            modifiers: null);
        Assert.NotNull(writeProfile);

        writeProfile!.Invoke(
            null,
            [new Dictionary<string, object?> { ["profile"] = InstallProfileStore.SlimProfile }, localRoot]);

        Assert.Empty(Directory.EnumerateFileSystemEntries(victim));
    }

    [Fact]
    public void R110C_InstallProfileStore_Load_ignores_a_junctioned_profile()
    {
        var victim = Path.Combine(_tempDir.FullName, "VictimProfileRead");
        Directory.CreateDirectory(victim);
        File.WriteAllText(Path.Combine(victim, InstallProfileStore.FileName), """{"profile":"slim","agentHooksInstalled":false}""");
        var junction = CreateJunction(Path.Combine(_tempDir.FullName, "ProfileReadRoot", "LockTier"), victim);

        var snapshot = InstallProfileStore.Load(Path.Combine(junction, InstallProfileStore.FileName));

        Assert.Equal(InstallProfileStore.FullProfile, snapshot.Profile);
        Assert.False(snapshot.CanUpgradeToFull);
    }

    [Fact]
    public void R110C_InstallProfileStore_does_not_write_through_a_junction_directory()
    {
        var victim = Path.Combine(_tempDir.FullName, "VictimProfile");
        var junction = CreateJunction(Path.Combine(_tempDir.FullName, "ProfileRoot", "LockTier"), victim);
        var profilePath = Path.Combine(junction, InstallProfileStore.FileName);

        var upgraded = InstallProfileStore.TryUpgradeToFull(profilePath);

        Assert.False(upgraded);
        Assert.False(File.Exists(Path.Combine(victim, InstallProfileStore.FileName)));
        Assert.Empty(Directory.EnumerateFileSystemEntries(victim));
    }

    [Fact]
    public void R110C_Payload_copy_into_junctioned_subdirectory_is_refused()
    {
        var installDir = Path.Combine(_tempDir.FullName, "InstallDir");
        Directory.CreateDirectory(installDir);
        var victim = Path.Combine(_tempDir.FullName, "VictimCommunity");
        CreateJunction(Path.Combine(installDir, "community"), victim);

        var source = Path.Combine(_tempDir.FullName, "feed.json");
        File.WriteAllText(source, """{"ok":true}""");
        var destination = Path.Combine(installDir, "community", "feed.json");

        var copyFile = typeof(SetupInstaller).GetMethod(
            "CopyFile",
            BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Static);
        Assert.NotNull(copyFile);

        var thrown = Record.Exception(() => copyFile!.Invoke(null, [source, destination, true]));
        Assert.NotNull(thrown);
        var actual = thrown is TargetInvocationException invocation && invocation.InnerException is not null
            ? invocation.InnerException
            : thrown;
        Assert.IsAssignableFrom<IOException>(actual);
        Assert.False(File.Exists(Path.Combine(victim, "feed.json")));
    }

    [Fact]
    public void R110C_CleanStaleInstallDirBinaries_never_deletes_outside_install_dir()
    {
        var installDir = Path.Combine(_tempDir.FullName, "App");
        var outsideDir = Path.Combine(_tempDir.FullName, "Outside");
        var userDataDir = Path.Combine(_tempDir.FullName, "UserData", "LockTier");
        Directory.CreateDirectory(installDir);
        Directory.CreateDirectory(outsideDir);
        Directory.CreateDirectory(userDataDir);

        // Normal stale binary inside InstallDir.
        File.WriteAllText(Path.Combine(installDir, "Stale.dll"), "stale");

        // Junction inside InstallDir pointing at unrelated files outside.
        var outsideVictim = Path.Combine(outsideDir, "victim.dll");
        File.WriteAllText(outsideVictim, "outside-victim");
        CreateJunction(Path.Combine(installDir, "linked"), outsideDir);

        // Traversal path in the legacy manifest pointing at a sibling outside InstallDir.
        var escapeFile = Path.Combine(_tempDir.FullName, "escape.dll");
        File.WriteAllText(escapeFile, "outside-escape");

        // Hard link inside InstallDir to a user history file outside.
        var history = Path.Combine(userDataDir, "history.dll");
        File.WriteAllText(history, "important-history");
        Assert.True(TryRunMklink($"/H \"{Path.Combine(installDir, "Hard.dll")}\" \"{history}\""));

        File.WriteAllText(
            Path.Combine(installDir, "install.json"),
            """{"managedFiles":["linked\\victim.dll","..\\escape.dll"]}""");

        var removed = SetupInstaller.CleanStaleInstallDirBinaries(
            installDir,
            new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            _ => { });

        Assert.Equal(2, removed);
        Assert.False(File.Exists(Path.Combine(installDir, "Stale.dll")));
        Assert.False(File.Exists(Path.Combine(installDir, "Hard.dll")));
        Assert.True(File.Exists(outsideVictim));
        Assert.Equal("outside-victim", File.ReadAllText(outsideVictim));
        Assert.True(File.Exists(escapeFile));
        Assert.True(File.Exists(history));
        Assert.Equal("important-history", File.ReadAllText(history));
        Assert.True(Directory.Exists(outsideDir));

        // A junction used as the install directory itself is refused outright.
        var aliasInstall = Path.Combine(_tempDir.FullName, "AliasInstall");
        CreateJunction(aliasInstall, outsideDir);
        var aliasRemoved = SetupInstaller.CleanStaleInstallDirBinaries(
            aliasInstall,
            new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            _ => { });
        Assert.Equal(0, aliasRemoved);
        Assert.True(File.Exists(outsideVictim));
    }

    [Fact]
    public void R110C_InstallProfileStore_TryUpgradeToFull_persists_on_normal_directory()
    {
        var directory = Path.Combine(_tempDir.FullName, "NormalProfile", "LockTier");
        Directory.CreateDirectory(directory);
        var profilePath = Path.Combine(directory, InstallProfileStore.FileName);
        File.WriteAllText(
            profilePath,
            """{"profile":"slim","agentHooksInstalled":false,"neuralEnabled":true,"customField":"keep"}""");

        Assert.True(InstallProfileStore.TryUpgradeToFull(profilePath));

        var loaded = InstallProfileStore.Load(profilePath);
        Assert.Equal(InstallProfileStore.FullProfile, loaded.Profile);
        Assert.True(loaded.AgentHooksInstalled);
        Assert.False(loaded.CanUpgradeToFull);
        Assert.Contains("customField", File.ReadAllText(profilePath), StringComparison.Ordinal);
    }

    [Fact]
    public void R110C_Profile_flag_is_inert_and_does_not_enable_enterprise()
    {
        var options = SetupOptions.Parse(["--silent", "--accept-risk", "--profile", "enterprise"]);

        Assert.Null(options.ParseError);
        Assert.Equal(SetupInstallMode.Complete, options.EffectiveMode);
        Assert.False(options.HasEnterpriseProvisioning);
        Assert.Null(options.InlineLicenseKey);
    }

    [Fact]
    public void R110C_ProvisionEnterpriseArtifacts_refuses_junction_targets_and_invalid_keys()
    {
        // Junctions planted at %ProgramData%\LockTier or managed-policy.json must be refused.
        var victimData = Path.Combine(_tempDir.FullName, "VictimProgramData");
        Directory.CreateDirectory(victimData);
        var progDataLinkedDir = Path.Combine(_tempDir.FullName, "ProgramDataLinked");
        Directory.CreateDirectory(progDataLinkedDir);
        CreateJunction(Path.Combine(progDataLinkedDir, "LockTier"), victimData);

        var preset = SetupOptions.Parse(["--enterprise", "--enterprise-hardened", "--strict-offline"]);
        var linkedDirError = SetupInstaller.ProvisionEnterpriseArtifacts(
            preset, _ => { }, progDataLinkedDir, Path.Combine(_tempDir.FullName, "Local1"));
        Assert.False(string.IsNullOrWhiteSpace(linkedDirError));
        Assert.Empty(Directory.EnumerateFileSystemEntries(victimData));

        var progData = Path.Combine(_tempDir.FullName, "ProgramData");
        Directory.CreateDirectory(Path.Combine(progData, "LockTier"));
        var victimPolicy = Path.Combine(_tempDir.FullName, "VictimPolicy");
        CreateJunction(Path.Combine(progData, "LockTier", "managed-policy.json"), victimPolicy);

        var linkedFileError = SetupInstaller.ProvisionEnterpriseArtifacts(
            preset, _ => { }, progData, Path.Combine(_tempDir.FullName, "Local2"));
        Assert.False(string.IsNullOrWhiteSpace(linkedFileError));
        Assert.Empty(Directory.EnumerateFileSystemEntries(victimPolicy));

        // Invalid/unsupported ECDSA license fails closed and writes neither license nor policy.
        var badKey = SetupOptions.Parse(["--enterprise", "--license-key=islic1.invalid.signature", "--enterprise-hardened"]);
        var badKeyError = SetupInstaller.ProvisionEnterpriseArtifacts(
            badKey, _ => { }, Path.Combine(_tempDir.FullName, "ProgramDataBad"),
            Path.Combine(_tempDir.FullName, "LocalBad"));
        Assert.False(string.IsNullOrWhiteSpace(badKeyError));
        Assert.Contains("ECDSA", badKeyError!, StringComparison.OrdinalIgnoreCase);
        Assert.False(File.Exists(Path.Combine(_tempDir.FullName, "ProgramDataBad", "LockTier", "license.key")));
        Assert.False(File.Exists(Path.Combine(_tempDir.FullName, "ProgramDataBad", "LockTier", "managed-policy.json")));
        Assert.False(File.Exists(Path.Combine(_tempDir.FullName, "LocalBad", "LockTier", "license.key")));

        // Policy-only hardened deployment is accepted by design and never fabricates a license file.
        var policyOnlyData = Path.Combine(_tempDir.FullName, "ProgramDataPolicyOnly");
        var policyOnlyLocal = Path.Combine(_tempDir.FullName, "LocalPolicyOnly");
        var policyOnlyError = SetupInstaller.ProvisionEnterpriseArtifacts(preset, _ => { }, policyOnlyData, policyOnlyLocal);
        Assert.Null(policyOnlyError);
        Assert.True(File.Exists(Path.Combine(policyOnlyData, "LockTier", "managed-policy.json")));
        Assert.False(File.Exists(Path.Combine(policyOnlyData, "LockTier", "license.key")));
        Assert.False(File.Exists(Path.Combine(policyOnlyLocal, "LockTier", "license.key")));
    }
}
