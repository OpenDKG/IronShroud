// SPDX-License-Identifier: GPL-3.0-or-later
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using LockTier.Contracts;
using LockTier.Contracts.Threat;
using LockTier.Presentation;
using Xunit;

namespace LockTier.Presentation.Tests;

[Collection("R95StrictOffline")]
public sealed class StrictOfflineThreatShareAndDkgR115F3Tests : IDisposable
{
    private readonly string _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r115f3-{Guid.NewGuid():N}")).FullName;

    private readonly string? _previousOffline = Environment.GetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable);
    private readonly string? _previousConfig = Environment.GetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable);
    private readonly string? _previousDkgUrl = Environment.GetEnvironmentVariable("LOCKTIER_DKG_URL");

    public void Dispose()
    {
        Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, _previousOffline);
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, _previousConfig);
        Environment.SetEnvironmentVariable("LOCKTIER_DKG_URL", _previousDkgUrl);
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    private void ActivateOfflineEnv()
    {
        var config = Path.Combine(_tempDir, "offline-mode.json");
        File.WriteAllText(config, """{"mode":"block","offlineMode":false}""", new UTF8Encoding(false));
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, config);
        Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, "1");
        Assert.True(StrictOfflineGate.IsActive());
        Assert.True(LockTierGuardModeStore.IsStrictOfflineActive());
    }

    [Fact]
    public async Task ThreatShareCli_offline_env_blocks_report_and_retract_before_planner_or_process_start()
    {
        ActivateOfflineEnv();
        var plannerCalls = 0;
        var processStarts = 0;
        var cli = new ThreatShareCli(() =>
        {
            plannerCalls++;
            return "hermes.exe";
        })
        {
            ProcessStartForTests = _ =>
            {
                processStarts++;
                return null;
            },
        };

        var report = await cli.ReportAsync(PublishableCandidate(), CancellationToken.None);
        Assert.Equal(ThreatShareReportStatus.Rejected, report.Status);
        Assert.Contains("Strict Offline", report.Outcome, StringComparison.OrdinalIgnoreCase);
        Assert.False(report.Submitted);
        Assert.False(report.Ambiguous);
        Assert.Equal(0, processStarts);
        Assert.Equal(0, plannerCalls);

        var retract = await cli.RetractAsync("ioc:domain:c2.example.org", CancellationToken.None);
        Assert.Equal(ThreatShareReportStatus.Rejected, retract.Status);
        Assert.Contains("Strict Offline", retract.Outcome, StringComparison.OrdinalIgnoreCase);
        Assert.False(retract.Submitted);
        Assert.False(retract.Ambiguous);
        Assert.Equal(0, processStarts);
        Assert.Equal(0, plannerCalls);
    }

    [Fact]
    public async Task ThreatShareCli_offline_config_file_blocks_report_and_retract_before_reporter()
    {
        var config = Path.Combine(_tempDir, "offline-config.json");
        File.WriteAllText(config, """{"mode":"block","offlineMode":true}""", new UTF8Encoding(false));
        Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, null);
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, config);
        Assert.True(StrictOfflineGate.IsActive());
        Assert.True(LockTierGuardModeStore.IsStrictOfflineActive());

        var plannerCalls = 0;
        var processStarts = 0;
        var cli = new ThreatShareCli(() =>
        {
            plannerCalls++;
            return "hermes.exe";
        })
        {
            ProcessStartForTests = _ =>
            {
                processStarts++;
                return null;
            },
        };

        var report = await cli.ReportAsync(PublishableCandidate(), CancellationToken.None);
        Assert.Equal(ThreatShareReportStatus.Rejected, report.Status);
        Assert.Contains("Strict Offline", report.Outcome, StringComparison.OrdinalIgnoreCase);

        var retract = await cli.RetractAsync("ioc:domain:c2.example.org", CancellationToken.None);
        Assert.Equal(ThreatShareReportStatus.Rejected, retract.Status);
        Assert.Contains("Strict Offline", retract.Outcome, StringComparison.OrdinalIgnoreCase);

        Assert.Equal(0, processStarts);
        Assert.Equal(0, plannerCalls);
    }

    [Fact]
    public async Task ThreatShareCli_process_seam_still_detects_reporter_attempts_when_online()
    {
        var config = Path.Combine(_tempDir, "online-mode.json");
        File.WriteAllText(config, """{"mode":"block","offlineMode":false}""", new UTF8Encoding(false));
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, config);
        Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, null);
        Assert.False(StrictOfflineGate.IsActive());
        Assert.False(LockTierGuardModeStore.IsStrictOfflineActive());

        var processStarts = 0;
        var cli = new ThreatShareCli(() => null)
        {
            ProcessStartForTests = _ =>
            {
                processStarts++;
                return null;
            },
        };

        // Online behavior is unchanged: the launcher reaches its plans and the process seam,
        // and a launcher that never starts is reported as a retryable failure.
        var retract = await cli.RetractAsync("ioc:domain:c2.example.org", CancellationToken.None);
        Assert.Equal(ThreatShareReportStatus.RetryableFailure, retract.Status);
        Assert.True(processStarts > 0);
    }

    [Fact]
    public void LiteModuleRuntime_offline_blocks_membridge_start_and_remote_dkg_client_without_side_effects()
    {
        ActivateOfflineEnv();
        var attemptsField = typeof(LiteModuleRuntime).GetField(
            "s_membridgeAutoStartAttempts", BindingFlags.Static | BindingFlags.NonPublic)!;
        var lastAttemptField = typeof(LiteModuleRuntime).GetField(
            "s_lastMembridgeAutoStartAttempt", BindingFlags.Static | BindingFlags.NonPublic)!;
        var reasonField = typeof(LiteModuleRuntime).GetField(
            "<LastMembridgeUnavailableReason>k__BackingField", BindingFlags.Static | BindingFlags.NonPublic)!;
        var previousAttempts = attemptsField.GetValue(null);
        var previousLastAttempt = lastAttemptField.GetValue(null);
        var previousReason = reasonField.GetValue(null);
        try
        {
            attemptsField.SetValue(null, 0);
            lastAttemptField.SetValue(null, DateTimeOffset.MinValue);
            reasonField.SetValue(null, null);

            var installDir = Path.Combine(_tempDir, "install");
            Directory.CreateDirectory(installDir);
            File.WriteAllBytes(Path.Combine(installDir, "membridged.exe"), [0x4d, 0x5a]);
            File.WriteAllBytes(Path.Combine(installDir, "vcruntime140.dll"), []);
            var dataDir = Path.Combine(_tempDir, "membridge-data");
            var port = FreePort();

            var started = LiteModuleRuntime.TryEnsureMembridgedStarted(
                installDir,
                dataDir,
                port,
                byoNodeUrl: "https://remote.example.invalid",
                byoNodeTokenFile: Path.Combine(_tempDir, "token.txt"));

            Assert.False(started);
            Assert.False(Directory.Exists(dataDir));
            Assert.Equal(0, (int)attemptsField.GetValue(null)!);
            Assert.Contains(
                "Strict Offline",
                (string?)LiteModuleRuntime.LastMembridgeUnavailableReason ?? string.Empty,
                StringComparison.OrdinalIgnoreCase);

            Environment.SetEnvironmentVariable("LOCKTIER_DKG_URL", "http://127.0.0.1:59999");
            Assert.Null(LiteModuleRuntime.TryCreateMembridgeClient(dataDir, port));
            Assert.Null(LiteModuleRuntime.TryCreateRemoteDkgClient());

            // Online control: the remote DKG client factory still behaves as before.
            var onlineConfig = Path.Combine(_tempDir, "online-mode-2.json");
            File.WriteAllText(onlineConfig, """{"mode":"block","offlineMode":false}""", new UTF8Encoding(false));
            Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, null);
            Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, onlineConfig);
            using var onlineClient = LiteModuleRuntime.TryCreateRemoteDkgClient();
            Assert.NotNull(onlineClient);
        }
        finally
        {
            attemptsField.SetValue(null, previousAttempts);
            lastAttemptField.SetValue(null, previousLastAttempt);
            reasonField.SetValue(null, previousReason);
        }
    }

    private static int FreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static ThreatShareCandidate PublishableCandidate() => new()
    {
        Id = "ioc:domain:c2.example.org",
        IndicatorType = "domain",
        Value = "c2.example.org",
        Reason = "command-and-control",
        Context = "fetched-by-tool",
        Source = ThreatShareSource.Operator,
        Severity = "high",
        EvidenceClass = ThreatShareEvidenceClass.ReproducibleAttackArtifact,
        ProofGrade = ThreatShareProofGrade.Reproduced,
        PublicationEligibility = ThreatSharePublicationEligibility.NeedsOperatorReview,
        EligibilityReasonCode = "READY_FOR_OPERATOR_REVIEW",
    };
}
