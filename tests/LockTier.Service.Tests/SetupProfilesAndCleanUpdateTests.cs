// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text.Json;
using LockTier.Core;
using LockTier.Presentation;
using LockTier.Setup;
using Xunit;

namespace LockTier.Service.Tests;

public sealed class SetupProfilesAndCleanUpdateTests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-setup-v130-{Guid.NewGuid():N}"));

    public void Dispose()
    {
        if (_tempDir.Exists)
        {
            _tempDir.Delete(recursive: true);
        }
    }

    [Fact]
    public void SetupOptions_parses_full_partial_slim_custom_and_enterprise_modes_cleanly()
    {
        var full = SetupOptions.Parse(["--full"]);
        Assert.Null(full.ParseError);
        Assert.Equal(SetupInstallMode.Complete, full.EffectiveMode);
        Assert.True(full.EffectiveFirewallShield);
        Assert.True(full.EffectivePrivacyShield);
        Assert.True(full.EffectiveDeviceShield);
        Assert.True(full.EffectiveNeuralGuard);
        Assert.True(full.EffectiveInstallAgentHooks);
        Assert.True(full.EffectiveIncludeDeveloperTools);

        var partial = SetupOptions.Parse(["--partial"]);
        Assert.Null(partial.ParseError);
        Assert.Equal(SetupInstallMode.Light, partial.EffectiveMode);
        Assert.True(partial.EffectiveNeuralGuard);
        Assert.False(partial.EffectiveInstallAgentHooks);
        Assert.True(partial.EffectiveIncludeDeveloperTools);

        var slim = SetupOptions.Parse(["--slim"]);
        Assert.Null(slim.ParseError);
        Assert.Equal(SetupInstallMode.Slim, slim.EffectiveMode);
        Assert.True(slim.EffectiveFirewallShield);
        Assert.True(slim.EffectivePrivacyShield);
        Assert.True(slim.EffectiveDeviceShield);
        Assert.True(slim.EffectiveNeuralGuard);
        Assert.False(slim.EffectiveInstallAgentHooks);
        Assert.False(slim.EffectiveIncludeDeveloperTools);

        var custom = SetupOptions.Parse(["--custom", "--no-neural", "--no-privacy-shield", "--with-agent-hooks"]);
        Assert.Null(custom.ParseError);
        Assert.Equal(SetupInstallMode.Optional, custom.EffectiveMode);
        Assert.False(custom.EffectiveNeuralGuard);
        Assert.False(custom.EffectivePrivacyShield);
        Assert.True(custom.EffectiveInstallAgentHooks);

        var ent = SetupOptions.Parse(["--enterprise", "--license-key=islic1.test.sig", "--enterprise-hardened", "--strict-offline"]);
        Assert.Null(ent.ParseError);
        Assert.Equal(SetupInstallMode.Enterprise, ent.EffectiveMode);
        Assert.True(ent.HasEnterpriseProvisioning);
        Assert.Equal("islic1.test.sig", ent.InlineLicenseKey);
        Assert.True(ent.ApplyEnterpriseHardenedPreset);
        Assert.True(ent.ForceStrictOfflinePreset);
    }

    [Fact]
    public void CleanStaleInstallDirBinaries_removes_obsolete_binaries_while_preserving_user_history()
    {
        var installDir = Path.Combine(_tempDir.FullName, "App");
        var userDataDir = Path.Combine(_tempDir.FullName, "UserData", "LockTier");
        Directory.CreateDirectory(installDir);
        Directory.CreateDirectory(userDataDir);

        // Simulate previous installation with obsolete DLLs + current binaries
        File.WriteAllText(Path.Combine(installDir, "LockTier.Desktop.exe"), "new-desktop");
        File.WriteAllText(Path.Combine(installDir, "LockTier.Service.exe"), "new-service");
        File.WriteAllText(Path.Combine(installDir, "locktier-neurald.exe"), "new-neural");
        File.WriteAllText(Path.Combine(installDir, "onnxruntime.dll"), "new-ort");
        File.WriteAllText(Path.Combine(installDir, "Obsolete.Legacy.dll"), "old-dll");
        File.WriteAllText(Path.Combine(installDir, "OldHelper.exe"), "old-exe");
        File.WriteAllText(Path.Combine(installDir, "install.json"), """{"managedFiles":["Obsolete.Legacy.dll","LockTier.Desktop.exe"]}""");

        // User history & quarantine outside InstallDir
        var historyFile = Path.Combine(userDataDir, "blackbox-audit.jsonl");
        var quarFile = Path.Combine(userDataDir, "sample.quar");
        File.WriteAllText(historyFile, "important-history");
        File.WriteAllText(quarFile, "quarantined-payload");

        var currentFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "LockTier.Desktop.exe",
            "LockTier.Service.exe",
            "locktier-neurald.exe",
            "onnxruntime.dll",
        };

        var logs = new List<string>();
        var removed = SetupInstaller.CleanStaleInstallDirBinaries(installDir, currentFiles, logs.Add);

        Assert.Equal(2, removed);
        Assert.False(File.Exists(Path.Combine(installDir, "Obsolete.Legacy.dll")));
        Assert.False(File.Exists(Path.Combine(installDir, "OldHelper.exe")));
        Assert.True(File.Exists(Path.Combine(installDir, "LockTier.Desktop.exe")));
        Assert.True(File.Exists(Path.Combine(installDir, "locktier-neurald.exe")));
        Assert.True(File.Exists(Path.Combine(installDir, "onnxruntime.dll")));
        Assert.Equal("important-history", File.ReadAllText(historyFile));
        Assert.Equal("quarantined-payload", File.ReadAllText(quarFile));
    }

    [Fact]
    public void ApplyLocalShieldDefaults_enables_all_shields_for_full_and_sets_simple_mode_for_slim_without_overwriting_existing()
    {
        var fullLocalData = Path.Combine(_tempDir.FullName, "FullLocal");
        var fullOpts = SetupOptions.Parse(["--full"]);
        SetupDefaults.ApplyLocalShieldDefaults(fullOpts, _ => { }, fullLocalData);

        var fullNeural = new NeuralGuardSettingsStore(fullLocalData).Load();
        var fullClip = new ClipboardShieldSettingsStore(Path.Combine(fullLocalData, "LockTier", "clipboard-shield-settings.json")).Load();
        Assert.True(fullNeural.Enabled);
        Assert.True(fullNeural.AutoSyncModel);
        Assert.False(fullNeural.CommunitySharingEnabled);
        Assert.True(fullClip.Enabled);

        // Slim profile sets UiMode.Simple on fresh install, but preserves existing custom settings on update
        var slimLocalData = Path.Combine(_tempDir.FullName, "SlimLocal");
        var slimOpts = SetupOptions.Parse(["--slim"]);
        SetupDefaults.ApplyLocalShieldDefaults(slimOpts, _ => { }, slimLocalData);
        var uiModePath = Path.Combine(slimLocalData, "LockTier", "ui-mode.txt");
        Assert.Equal(UiMode.Simple, UiModeSettingsStore.Load(uiModePath));

        // Update must preserve user's switched mode
        UiModeSettingsStore.Save(UiMode.Mini, uiModePath);
        SetupDefaults.ApplyLocalShieldDefaults(slimOpts, _ => { }, slimLocalData);
        Assert.Equal(UiMode.Mini, UiModeSettingsStore.Load(uiModePath));
    }

    [Fact]
    public void ProvisionEnterpriseArtifacts_rejects_invalid_key_and_writes_hardened_policy()
    {
        var progData = Path.Combine(_tempDir.FullName, "ProgramData");
        var localData = Path.Combine(_tempDir.FullName, "LocalAppData");

        var badKeyOpts = SetupOptions.Parse(["--enterprise", "--license-key=islic1.invalid.signature"]);
        var badErr = SetupInstaller.ProvisionEnterpriseArtifacts(badKeyOpts, _ => { }, progData, localData);
        Assert.False(string.IsNullOrWhiteSpace(badErr));
        Assert.Contains("ECDSA", badErr!, StringComparison.OrdinalIgnoreCase);

        var presetOpts = SetupOptions.Parse(["--enterprise", "--enterprise-hardened", "--strict-offline"]);
        var okErr = SetupInstaller.ProvisionEnterpriseArtifacts(presetOpts, _ => { }, progData, localData);
        Assert.Null(okErr);

        var policyPath = Path.Combine(progData, "LockTier", "managed-policy.json");
        Assert.True(File.Exists(policyPath));
        var rawPolicyBytes = File.ReadAllBytes(policyPath);
        Assert.True(rawPolicyBytes.Length > 2 && rawPolicyBytes[0] == (byte)'{', "managed-policy.json must be written as UTF-8 without BOM.");
        using var doc = JsonDocument.Parse(rawPolicyBytes);
        Assert.True(doc.RootElement.GetProperty("lockProtectionOn").GetBoolean());
        Assert.True(doc.RootElement.GetProperty("lockPrivacyShieldOn").GetBoolean());
        Assert.True(doc.RootElement.GetProperty("forceNeuralGuardOn").GetBoolean());
        Assert.True(doc.RootElement.GetProperty("forceStrictOffline").GetBoolean());

        // EnterpriseManagedPolicy.Load must also tolerate a UTF-8 BOM written by Windows editors/PowerShell.
        var bomPath = Path.Combine(_tempDir.FullName, "bom-policy.json");
        File.WriteAllBytes(bomPath, new byte[] { 0xEF, 0xBB, 0xBF }.Concat(rawPolicyBytes).ToArray());
        var fakeEnterprise = new LockTierLicenseInfo(
            true, "Acme", "enterprise", 10, DateTimeOffset.UtcNow.AddDays(30),
            ["managed-policy"], "OK", "LT-TEST");
        var loadedBom = EnterpriseManagedPolicy.Load(fakeEnterprise, bomPath);
        Assert.True(loadedBom.IsEnforced);
        Assert.True(loadedBom.ForceNeuralGuardOn);
        Assert.True(loadedBom.ForceStrictOffline);
    }

    [Fact]
    public void SetupProfileCatalog_exposes_complete_what_is_included_details_for_all_profiles()
    {
        foreach (var mode in Enum.GetValues<SetupInstallMode>())
        {
            var details = SetupProfileCatalog.Get(mode);
            Assert.False(string.IsNullOrWhiteSpace(details.Name));
            Assert.False(string.IsNullOrWhiteSpace(details.Tagline));
            Assert.NotEmpty(details.InstalledItems);
            Assert.NotEmpty(details.ProtectedAgainst);
            Assert.False(string.IsNullOrWhiteSpace(details.NotIncludedNote));
        }
    }

    [Fact]
    public void NormalizeChosenInstallDir_appends_LockTier_subfolder_and_rejects_unc_paths()
    {
        var parentApps = Path.Combine(_tempDir.FullName, "Apps");
        Directory.CreateDirectory(parentApps);

        var scoped = SetupInstaller.NormalizeChosenInstallDir(parentApps, out var err1);
        Assert.Null(err1);
        Assert.Equal(Path.Combine(parentApps, "LockTier"), scoped);

        var alreadyNamed = Path.Combine(parentApps, "LockTier");
        var kept = SetupInstaller.NormalizeChosenInstallDir(alreadyNamed, out var err2);
        Assert.Null(err2);
        Assert.Equal(alreadyNamed, kept);

        var unc = SetupInstaller.NormalizeChosenInstallDir(@"\\fileserver\share\LockTier", out var err3);
        Assert.Null(unc);
        Assert.False(string.IsNullOrWhiteSpace(err3));
    }
}
