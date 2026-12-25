// SPDX-License-Identifier: GPL-3.0-or-later
using System.IO;
using System.Text;
using LockTier.Contracts;
using Xunit;

namespace LockTier.Contracts.Tests;

[CollectionDefinition("R115F1StrictOfflineConfig", DisableParallelization = true)]
public sealed class R115F1StrictOfflineConfigDefinition
{
}

[Collection("R115F1StrictOfflineConfig")]
public sealed class StrictOfflineGateConfigParityR115Tests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r115f1-gate-{Guid.NewGuid():N}"));

    private readonly string? _previousOffline = Environment.GetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable);
    private readonly string? _previousConfig = Environment.GetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable);
    private readonly Func<string>? _previousDefaultPath = StrictOfflineGate.DefaultConfigPathOverrideForTests;

    public StrictOfflineGateConfigParityR115Tests()
    {
        Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, null);
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, null);
        StrictOfflineGate.DefaultConfigPathOverrideForTests = () => DefaultConfigPath;
    }

    private string DefaultConfigPath => Path.Combine(_tempDir.FullName, "locktierguard-mode.json");

    private string OverridePath => Path.Combine(_tempDir.FullName, "override-mode.json");

    public void Dispose()
    {
        StrictOfflineGate.DefaultConfigPathOverrideForTests = _previousDefaultPath;
        Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, _previousOffline);
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, _previousConfig);
        try
        {
            if (_tempDir.Exists)
            {
                _tempDir.Delete(recursive: true);
            }
        }
        catch
        {
        }
    }

    private static void WriteJson(string path, string json) =>
        File.WriteAllText(path, json, new UTF8Encoding(false));

    private static string ModeJson(bool offlineMode) =>
        $$"""{"mode":"block","offlineMode":{{(offlineMode ? "true" : "false")}}}""";

    [Theory]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(false, true)]
    public void R115F1_SO07_override_with_explicit_offlineMode_wins_over_default(
        bool overrideOffline,
        bool defaultOffline)
    {
        WriteJson(DefaultConfigPath, ModeJson(defaultOffline));
        WriteJson(OverridePath, ModeJson(overrideOffline));
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, OverridePath);

        Assert.Equal(overrideOffline, StrictOfflineGate.IsActive());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void R115F1_SO07_override_without_offlineMode_falls_back_to_default_config(bool defaultOffline)
    {
        WriteJson(DefaultConfigPath, ModeJson(defaultOffline));
        WriteJson(OverridePath, """{"mode":"block"}""");
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, OverridePath);

        Assert.Equal(defaultOffline, StrictOfflineGate.IsActive());
    }

    [Fact]
    public void R115F1_SO07_missing_override_file_falls_back_to_default_config()
    {
        WriteJson(DefaultConfigPath, ModeJson(true));
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, OverridePath);
        Assert.False(File.Exists(OverridePath));

        Assert.True(StrictOfflineGate.IsActive());
    }

    [Fact]
    public void R115F1_SO07_explicit_false_override_is_not_overridden_by_malformed_default()
    {
        WriteJson(DefaultConfigPath, """{"mode":"block", """);
        WriteJson(OverridePath, ModeJson(false));
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, OverridePath);

        Assert.False(StrictOfflineGate.IsActive());
    }

    [Fact]
    public void R115F1_SO07_missing_override_and_missing_default_is_inactive()
    {
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, OverridePath);

        Assert.False(StrictOfflineGate.IsActive());
    }

    [Fact]
    public void R115F1_SO07_malformed_override_config_fails_closed()
    {
        WriteJson(OverridePath, """{"mode":"block", """);
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, OverridePath);

        Assert.True(StrictOfflineGate.IsActive());
    }

    [Fact]
    public void R115F1_SO07_partial_override_with_malformed_default_fails_closed()
    {
        WriteJson(DefaultConfigPath, """{"mode":"block", """);
        WriteJson(OverridePath, """{"mode":"block"}""");
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, OverridePath);

        Assert.True(StrictOfflineGate.IsActive());
    }

    [Fact]
    public void R115F1_SO07_non_object_config_root_fails_closed()
    {
        WriteJson(DefaultConfigPath, "[]");

        Assert.True(StrictOfflineGate.IsActive());
    }

    [Fact]
    public void R115F1_SO07_io_error_reading_default_config_fails_closed()
    {
        WriteJson(DefaultConfigPath, ModeJson(false));
        using var exclusive = new FileStream(
            DefaultConfigPath,
            FileMode.Open,
            FileAccess.ReadWrite,
            FileShare.None);
        WriteJson(OverridePath, """{"mode":"block"}""");
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, OverridePath);

        Assert.True(StrictOfflineGate.IsActive());
    }
}
