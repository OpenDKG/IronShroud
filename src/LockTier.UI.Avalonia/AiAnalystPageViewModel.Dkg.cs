// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using LockTier.Contracts.Ai;
using LockTier.Contracts.Blackbox;
using LockTier.Contracts.Dkg;
using LockTier.Presentation;

namespace LockTier.UI.Avalonia;

public sealed partial class AiAnalystPageViewModel
{
    [ObservableProperty]
    private string _dkgContextGraphId = "locktier-security-memory";

    [ObservableProperty]
    private string _dkgMemoryStatusText = "Opt-in DKG Working Memory saves only the finding you explicitly select.";

    [ObservableProperty]
    private string? _lastDkgAssetName;

    private string? _lastMembridgeMemoryId;

    /// <summary>
    /// Explicitly saves the currently selected AI Analyst finding to private DKG Working Memory (WM).
    /// Prefers lightweight DKG Edge Lite (<c>membridged</c>) when available, falling back to a
    /// configured remote/BYO DKG v10 node or legacy local DKG home.
    /// Privacy-by-default: never runs automatically and never performs on-chain VM writes.
    /// </summary>
    [RelayCommand]
    private async Task SaveSelectedFindingToDkgWmAsync()
    {
        if (LiteModuleRuntime.IsStrictOfflineActive())
        {
            DkgMemoryStatusText = "Strict Offline Mode is active — DKG Working Memory saves are disabled (zero outbound requests).";
            return;
        }

        if (SelectedFinding is null)
        {
            DkgMemoryStatusText = "Select an AI Analyst finding first before saving to Working Memory.";
            return;
        }

        var graphId = string.IsNullOrWhiteSpace(DkgContextGraphId)
            ? "locktier-security-memory"
            : DkgContextGraphId.Trim();
        var assetName = BuildSafeAssetName(SelectedFinding);
        var (indicator, indicatorType) = ExtractFindingIndicator(SelectedFinding);
        var severity = NormalizeFindingSeverity(SelectedFinding.Severity);

        _ = LiteModuleRuntime.TryEnsureMembridgedStarted();
        using var membridge = LiteModuleRuntime.TryCreateMembridgeClient();
        if (membridge is not null)
        {
            try
            {
                var remembered = await membridge.RememberAsync(new MembridgeRememberRequest
                {
                    Namespace = graphId,
                    Type = "finding",
                    Title = SelectedFinding.Summary.Length > 140
                        ? SelectedFinding.Summary[..140]
                        : SelectedFinding.Summary,
                    Tags = ["security", severity, indicatorType],
                    Visibility = "local",
                    Data = new
                    {
                        findingId = assetName,
                        indicator,
                        indicatorType,
                        category = "ai-analyst-triage",
                        severity,
                        summary = SelectedFinding.Summary,
                        observedUtc = SelectedFinding.AnalysisTimestampUtc,
                        sourceComponent = "LockTier.AiAnalyst",
                        actionTaken = "advised",
                        redactedContext = SelectedFinding.RecommendedActions.Count > 0
                            ? SelectedFinding.RecommendedActions[0]
                            : null,
                    },
                }).ConfigureAwait(false);

                _lastMembridgeMemoryId = remembered.Id;
                LastDkgAssetName = assetName;
                DkgMemoryStatusText = $"Saved '{assetName}' to DKG Edge Lite encrypted Working Memory ({remembered.Id}).";
                return;
            }
            catch (Exception exception) when (exception is System.Net.Http.HttpRequestException or IOException or InvalidDataException)
            {
                // Fall through to remote/local DKG node if membridged is unreachable.
            }
        }

        using var dkgClient = ResolveDkgClient();
        if (dkgClient is null)
        {
            _lastMembridgeMemoryId = null;
            LastDkgAssetName = assetName;
            DkgMemoryStatusText = $"Staged '{assetName}' locally; click Share to send via OpenDKG Relay ({OpenDkgRelayClient.DefaultRelayUrl}) or configure a BYO DKG node.";
            return;
        }

        await dkgClient.EnsureContextGraphAsync(graphId, graphId, "LockTier agent security memory", accessPolicy: 1)
            .ConfigureAwait(false);

        var finding = new DkgThreatFinding(
            FindingId: assetName,
            Indicator: indicator,
            IndicatorType: indicatorType,
            Category: "ai-analyst-triage",
            Severity: severity,
            Summary: SelectedFinding.Summary,
            ObservedUtc: SelectedFinding.AnalysisTimestampUtc,
            SourceComponent: "LockTier.AiAnalyst",
            ActionTaken: "advised",
            RedactedContext: SelectedFinding.RecommendedActions.Count > 0 ? SelectedFinding.RecommendedActions[0] : null);

        var result = await dkgClient.WriteFindingToWorkingMemoryAsync(graphId, assetName, finding, finalize: true)
            .ConfigureAwait(false);

        if (result.Success)
        {
            _lastMembridgeMemoryId = null;
            LastDkgAssetName = assetName;
            DkgMemoryStatusText = $"Saved '{assetName}' to Working Memory ({result.QuadCount} quads).";
        }
        else
        {
            DkgMemoryStatusText = $"Working Memory save did not complete: {result.Detail}";
        }
    }

    /// <summary>
    /// Explicitly shares the most recently finalized Working Memory finding into Shared Working Memory (SWM).
    /// </summary>
    [RelayCommand]
    private async Task ShareLastFindingToDkgSwmAsync()
    {
        if (LiteModuleRuntime.IsStrictOfflineActive())
        {
            DkgMemoryStatusText = "Strict Offline Mode is active — zero outbound relay requests.";
            return;
        }

        if (string.IsNullOrWhiteSpace(LastDkgAssetName) && string.IsNullOrWhiteSpace(_lastMembridgeMemoryId))
        {
            DkgMemoryStatusText = "Save a finding to Working Memory first before sharing to Shared Working Memory.";
            return;
        }

        var graphId = string.IsNullOrWhiteSpace(DkgContextGraphId)
            ? "locktier-security-memory"
            : DkgContextGraphId.Trim();

        if (!string.IsNullOrWhiteSpace(_lastMembridgeMemoryId))
        {
            using var membridge = LiteModuleRuntime.TryCreateMembridgeClient();
            if (membridge is not null)
            {
                try
                {
                    var accepted = await membridge.ShareAsync(new MembridgeUpliftRequest
                    {
                        MemoryId = _lastMembridgeMemoryId,
                        ContextGraphId = graphId,
                        ExpectedAccessPolicy = "private",
                    }).ConfigureAwait(false);

                    DkgMemoryStatusText = string.Equals(accepted.Status, "blocked", StringComparison.OrdinalIgnoreCase)
                        ? $"Queued '{LastDkgAssetName}' locally (job {accepted.JobId}): {accepted.State?.Message ?? "configure a remote/BYO DKG v10 node URL in membridge-settings.json to share to SWM."}"
                        : $"Queued '{LastDkgAssetName}' for Shared Working Memory via DKG Edge Lite (job {accepted.JobId}).";
                    return;
                }
                catch (Exception exception) when (exception is System.Net.Http.HttpRequestException or IOException or InvalidDataException)
                {
                    DkgMemoryStatusText = $"DKG Edge Lite share failed: {exception.Message}";
                    return;
                }
            }
        }

        using var dkgClient = ResolveDkgClient();
        if (dkgClient is not null && !string.IsNullOrWhiteSpace(LastDkgAssetName))
        {
            var result = await dkgClient.ShareFindingToSharedWorkingMemoryAsync(graphId, LastDkgAssetName)
                .ConfigureAwait(false);

            DkgMemoryStatusText = result.Success
                ? $"Shared '{LastDkgAssetName}' to Shared Working Memory (promoted {result.PromotedCount})."
                : $"Shared Working Memory share failed: {result.Detail}";
            return;
        }

        if (SelectedFinding is null)
        {
            DkgMemoryStatusText = "Select a finding to share via OpenDKG Relay.";
            return;
        }

        if (!ThreatSharingConsent.HasConsent())
        {
            DkgMemoryStatusText = "Community threat sharing is opt-in and currently off — enable sharing in ThreatShield before submitting to OpenDKG Relay.";
            return;
        }

        try
        {
            var (indicator, indicatorType) = ExtractFindingIndicator(SelectedFinding);
            using var relay = new OpenDkgRelayClient();
            var submitted = await relay.SubmitFindingAsync(new OpenDkgRelayFindingRequest
            {
                ContextGraphId = graphId,
                Indicator = indicator,
                IndicatorType = indicatorType,
                Category = "ai-analyst-triage",
                Severity = NormalizeFindingSeverity(SelectedFinding.Severity),
                Summary = SelectedFinding.Summary.Length > 400 ? SelectedFinding.Summary[..400] : SelectedFinding.Summary,
                SourceComponent = "LockTier.AiAnalyst",
                ObservedUtc = SelectedFinding.AnalysisTimestampUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
            }).ConfigureAwait(false);

            DkgMemoryStatusText = submitted.Ok
                ? $"Shared via OpenDKG Relay ({submitted.Id}, status: {submitted.Status}{(submitted.Deduplicated ? ", deduplicated" : string.Empty)})."
                : $"OpenDKG Relay rejected share: {submitted.Error ?? "unknown error"}.";
        }
        catch (Exception exception) when (exception is System.Net.Http.HttpRequestException or IOException or TaskCanceledException)
        {
            DkgMemoryStatusText = $"Could not reach OpenDKG Relay ({OpenDkgRelayClient.DefaultRelayUrl}): {exception.Message}";
        }
    }

    private static DkgMemoryClient? ResolveDkgClient()
    {
        if (LiteModuleRuntime.IsStrictOfflineActive())
        {
            return null;
        }

        var remote = LiteModuleRuntime.TryCreateRemoteDkgClient();
        if (remote is not null)
        {
            return remote;
        }

        var dkgHome = ResolveLocalDkgHome();
        return dkgHome is not null ? new DkgMemoryClient(dkgHome) : null;
    }

    private static string? ResolveLocalDkgHome()
    {
        var env = Environment.GetEnvironmentVariable("LOCKTIER_DKG_HOME") ?? Environment.GetEnvironmentVariable("DKG_HOME");
        if (!string.IsNullOrWhiteSpace(env) && Directory.Exists(env.Trim()))
        {
            return env.Trim();
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            var resolved = DkgHomeResolver.ResolveEffective(
                localAppData,
                static path => File.Exists(path) ? File.ReadAllText(path) : null,
                Directory.Exists);
            if (Directory.Exists(resolved))
            {
                return resolved;
            }
        }

        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var unixHome = string.IsNullOrWhiteSpace(userProfile) ? null : Path.Combine(userProfile, ".dkg");
        return unixHome is not null && Directory.Exists(unixHome) ? unixHome : null;
    }

    private static string BuildSafeAssetName(AiFinding finding) =>
        $"locktier-ai-{finding.AnalysisTimestampUtc.ToUniversalTime().ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture)}";

    private static (string Indicator, string IndicatorType) ExtractFindingIndicator(AiFinding finding)
    {
        var structured = finding.Indicators.FirstOrDefault(static item => !string.IsNullOrWhiteSpace(item.Value));
        if (structured is not null)
        {
            var type = structured.Type.Trim().ToLowerInvariant();
            return (
                structured.Value.Trim(),
                type is "domain" or "ip" or "command" or "package" or "skill" or "process" ? type : "domain");
        }

        return (finding.Summary.Length > 80 ? finding.Summary[..80] : finding.Summary, "process");
    }

    private static string NormalizeFindingSeverity(string severity)
    {
        var lower = severity.Trim().ToLowerInvariant();
        return lower is "low" or "medium" or "high" or "critical" ? lower : "medium";
    }
}
