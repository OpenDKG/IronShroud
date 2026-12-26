// SPDX-License-Identifier: GPL-3.0-or-later
using LockTier.UI.Avalonia;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class NeuralFindingContextAndAuthenticodeTests
{
    [Fact]
    public void Signed_temp_executable_is_not_flagged_as_unsigned_staging_dropper()
    {
        var previous = LockTierNeuralDashboardPageViewModel.SignatureVerifierForTests;
        LockTierNeuralDashboardPageViewModel.SignatureVerifierForTests =
            path => path.Contains("BackgroundDownload.exe", StringComparison.OrdinalIgnoreCase);
        try
        {
            var signedEv = LockTierNeuralDashboardPageViewModel.BuildObservedNetworkFlowEvent(
                "backgrounddownload.exe",
                @"C:\Users\dev\AppData\Local\Temp\vs-update\BackgroundDownload.exe",
                "23.200.87.13",
                443,
                isLocalOrPrivate: false);

            Assert.True(signedEv.IsSignedBinary);
            Assert.False(signedEv.IsTempOrDownloads);
            Assert.True(signedEv.UserTrustedApp);
            Assert.False(signedEv.DestIsNewEndpoint);

            var unsignedEv = LockTierNeuralDashboardPageViewModel.BuildObservedNetworkFlowEvent(
                "dropper.exe",
                @"C:\Users\dev\AppData\Local\Temp\dropper.exe",
                "198.51.100.42",
                443,
                isLocalOrPrivate: false);

            Assert.False(unsignedEv.IsSignedBinary);
            Assert.True(unsignedEv.IsTempOrDownloads);
            Assert.False(unsignedEv.UserTrustedApp);
            Assert.True(unsignedEv.DestIsNewEndpoint);
        }
        finally
        {
            LockTierNeuralDashboardPageViewModel.SignatureVerifierForTests = previous;
        }
    }

    [Fact]
    public void NeuralFindingRow_exposes_executable_folder_and_pid_context()
    {
        var row = new NeuralFindingRow(
            DateTimeOffset.UtcNow,
            "net:backgrounddownload",
            "backgrounddownload",
            "c2_beacon_dga",
            0.99f,
            HighConfidence: true,
            ["staging_drop", "unfamiliar_egress"],
            "staging_drop, unfamiliar_egress",
            "outbound backgrounddownload -> 23.200.87.13:443",
            FilePath: null,
            EdgeVerified: false,
            EdgeJudgeVersion: null,
            AppPath: @"C:\Users\dev\AppData\Local\Temp\vs\BackgroundDownload.exe",
            ProcessId: 4120);

        Assert.True(row.HasAppPath);
        Assert.Equal(@"C:\Users\dev\AppData\Local\Temp\vs", row.FolderPath);
        Assert.Contains("BackgroundDownload.exe", row.ProcessContextText, StringComparison.Ordinal);
        Assert.Contains("PID 4120", row.ProcessContextText, StringComparison.Ordinal);
    }
}
