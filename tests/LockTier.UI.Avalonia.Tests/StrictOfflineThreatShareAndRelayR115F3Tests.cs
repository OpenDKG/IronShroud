// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using LockTier.Contracts;
using LockTier.Contracts.Ai;
using LockTier.Contracts.Blackbox;
using LockTier.Contracts.Ipc;
using LockTier.Contracts.Monitoring;
using LockTier.Contracts.Reputation;
using LockTier.Contracts.Threat;
using LockTier.Presentation;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

[Collection("R95StrictOfflineUi")]
public sealed class StrictOfflineThreatShareAndRelayR115F3Tests : IDisposable
{
    private readonly DirectoryInfo _tempDir =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"locktier-r115f3-ui-{Guid.NewGuid():N}"));

    private readonly string? _previousOfflineConfig =
        Environment.GetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable);

    private readonly string? _previousOfflineEnv =
        Environment.GetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable);

    private readonly string? _previousDkgUrl = Environment.GetEnvironmentVariable("LOCKTIER_DKG_URL");

    public void Dispose()
    {
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, _previousOfflineConfig);
        Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, _previousOfflineEnv);
        Environment.SetEnvironmentVariable("LOCKTIER_DKG_URL", _previousDkgUrl);
        try
        {
            if (_tempDir.Exists)
            {
                _tempDir.Delete(recursive: true);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    private void ActivateOffline()
    {
        var config = Path.Combine(_tempDir.FullName, "offline-mode.json");
        File.WriteAllText(config, """{"mode":"block","offlineMode":false}""", new UTF8Encoding(false));
        Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, config);
        Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, "1");
        Assert.True(StrictOfflineGate.IsActive());
        Assert.True(LockTierGuardModeStore.IsStrictOfflineActive());
    }

    private string CreateAutoSyncStore(bool enabled)
    {
        var path = Path.Combine(_tempDir.FullName, $"auto-sync-{Guid.NewGuid():N}.json");
        File.WriteAllText(
            path,
            $$"""{"enabled":{{(enabled ? "true" : "false")}},"lastAttemptUtc":"0001-01-01T00:00:00+00:00","lastStatus":"Auto-sync"}""",
            new UTF8Encoding(false));
        return path;
    }

    [Fact]
    public async Task Offline_threat_share_submit_share_and_retract_are_blocked_without_confirm_ipc_or_reporter()
    {
        ActivateOffline();
        var handler = new RecordingBlackboxHandler(report: false);
        using var http = new HttpClient(handler) { BaseAddress = new Uri("http://127.0.0.1:9700/") };
        using var blackbox = new BlackboxDashboardClient(http, listenerInspector: BlackboxOwnedListener.Instance);
        var ui = new StubUserInteraction(confirmResult: true);
        var service = new StubThreatShareService();
        var timers = new StubTimerFactory();
        var processStarts = 0;
        var cli = new ThreatShareCli
        {
            ProcessStartForTests = _ =>
            {
                processStarts++;
                return null;
            },
        };
        using var security = new SecurityPageViewModel(
            ui, new StubSecurityDialogs(), new StubProtector(), timers, new StubShellActions());
        using var agents = new AgentsPageViewModel(
            security,
            agentSessions: null,
            ui,
            new StubBlackboxDialogs(),
            timers,
            service,
            blackbox,
            listenerInspector: BlackboxOwnedListener.Instance,
            threatShareCli: cli,
            autoSyncStore: new BlackboxAutoSyncStore(CreateAutoSyncStore(enabled: false)));

        var candidate = PublishableCandidate();
        var pending = new ThreatShareItem(candidate, ThreatShareState.Pending, string.Empty, null);
        var submitted = new ThreatShareItem(candidate, ThreatShareState.Submitted, "shared", DateTimeOffset.UtcNow);
        agents.ThreatShareCandidates.Add(pending);
        agents.SubmittedThreatShares.Add(submitted);
        typeof(AgentsPageViewModel)
            .GetField("_threatShareStatus", BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(agents, new ThreatShareQueueStatus
            {
                Pending = 1,
                Submitted = 1,
                TodaySubmitted = 0,
                DailyLimit = 10,
                Items = [pending, submitted],
            });
        agents.CanSubmitThreatShare = true;
        agents.CanShareThreatShareItem = true;

        await agents.SubmitThreatShareCommand.ExecuteAsync(null);
        Assert.Contains("Strict Offline", agents.ThreatShareActionText, StringComparison.OrdinalIgnoreCase);

        await agents.ShareThreatShareItemCommand.ExecuteAsync(pending);
        Assert.Contains("Strict Offline", agents.ThreatShareActionText, StringComparison.OrdinalIgnoreCase);

        await agents.RetractThreatShareCommand.ExecuteAsync(submitted);
        Assert.Contains("Strict Offline", agents.ThreatShareActionText, StringComparison.OrdinalIgnoreCase);

        Assert.Equal(0, processStarts);
        Assert.Empty(ui.Confirmations);
        Assert.Equal(0, service.SendCallCount);
    }

    [Fact]
    public async Task Offline_verified_graph_sync_and_auto_sync_never_call_blackbox_dashboard()
    {
        ActivateOffline();
        var handler = new RecordingBlackboxHandler(report: false);
        using var http = new HttpClient(handler) { BaseAddress = new Uri("http://127.0.0.1:9700/") };
        using var blackbox = new BlackboxDashboardClient(http, listenerInspector: BlackboxOwnedListener.Instance);
        var timers = new StubTimerFactory();
        using var security = new SecurityPageViewModel(
            new StubUserInteraction(confirmResult: false),
            new StubSecurityDialogs(),
            new StubProtector(),
            timers,
            new StubShellActions());
        using var agents = new AgentsPageViewModel(
            security,
            agentSessions: null,
            new StubUserInteraction(confirmResult: false),
            new StubBlackboxDialogs(),
            timers,
            serviceClient: null,
            blackboxClient: blackbox,
            listenerInspector: BlackboxOwnedListener.Instance,
            autoSyncStore: new BlackboxAutoSyncStore(CreateAutoSyncStore(enabled: true)));

        await agents.SyncVerifiedGraphCommand.ExecuteAsync(null);
        Assert.Equal(0, handler.SyncRequestCount);
        Assert.Contains("Strict Offline", agents.VerifiedSyncStateDetail, StringComparison.OrdinalIgnoreCase);

        var maybeAutoSync = typeof(AgentsPageViewModel).GetMethod(
            "MaybeAutoSyncAsync", BindingFlags.Instance | BindingFlags.NonPublic)!;
        await (Task)maybeAutoSync.Invoke(agents, null)!;
        Assert.Equal(0, handler.SyncRequestCount);
        Assert.Contains("Strict Offline", agents.AutoSyncStatusText, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Offline_blackbox_automatic_sharing_cannot_be_enabled_without_confirm_or_http()
    {
        ActivateOffline();
        var handler = new RecordingBlackboxHandler(report: false);
        using var http = new HttpClient(handler) { BaseAddress = new Uri("http://127.0.0.1:9700/") };
        using var blackbox = new BlackboxDashboardClient(http, listenerInspector: BlackboxOwnedListener.Instance);
        var ui = new StubUserInteraction(confirmResult: true);
        var timers = new StubTimerFactory();
        using var security = new SecurityPageViewModel(
            ui, new StubSecurityDialogs(), new StubProtector(), timers, new StubShellActions());
        using var agents = new AgentsPageViewModel(
            security,
            agentSessions: null,
            ui,
            new StubBlackboxDialogs(),
            timers,
            serviceClient: null,
            blackboxClient: blackbox,
            listenerInspector: BlackboxOwnedListener.Instance,
            autoSyncStore: new BlackboxAutoSyncStore(CreateAutoSyncStore(enabled: false)));
        typeof(AgentsPageViewModel)
            .GetField("_blackboxSharingKnown", BindingFlags.Instance | BindingFlags.NonPublic)!
            .SetValue(agents, true);
        agents.CanToggleBlackboxAutomaticSharing = true;
        agents.BlackboxAutomaticSharing = false;

        await agents.ToggleBlackboxAutomaticSharingCommand.ExecuteAsync(null);

        Assert.Contains("Strict Offline", agents.ThreatShareActionText, StringComparison.OrdinalIgnoreCase);
        Assert.False(agents.BlackboxAutomaticSharing);
        Assert.Equal(0, handler.SettingsWriteCount);
        Assert.Empty(ui.Confirmations);
    }

    [Fact]
    public async Task Offline_security_page_forces_both_relay_toggles_off()
    {
        ActivateOffline();
        var timers = new StubTimerFactory();
        using var security = new SecurityPageViewModel(
            new StubUserInteraction(confirmResult: false),
            new StubSecurityDialogs(),
            new StubProtector(),
            timers,
            new StubShellActions());
        await Task.Delay(100);

        Assert.False(GetPrivateField<bool>(security, "_blackboxRelayEnabled"));
        Assert.False(GetPrivateField<bool>(security, "_dkgRelayEnabled"));
    }

    [Fact]
    public async Task Offline_security_page_refuses_relay_reenable_and_module_autostart()
    {
        ActivateOffline();
        var timers = new StubTimerFactory();
        using var security = new SecurityPageViewModel(
            new StubUserInteraction(confirmResult: true),
            new StubSecurityDialogs(),
            new StubProtector(),
            timers,
            new StubShellActions());
        await Task.Delay(100);

        await security.ActOnModuleCommand.ExecuteAsync("Blackbox");
        Assert.False(GetPrivateField<bool>(security, "_blackboxRelayEnabled"));
        Assert.Contains("Strict Offline", security.InstallStatusText, StringComparison.OrdinalIgnoreCase);

        await security.ActOnModuleCommand.ExecuteAsync("OriginTrail DKG");
        Assert.False(GetPrivateField<bool>(security, "_dkgRelayEnabled"));
        Assert.Contains("Strict Offline", security.InstallStatusText, StringComparison.OrdinalIgnoreCase);

        await security.StartAllModulesCommand.ExecuteAsync(null);
        Assert.False(GetPrivateField<bool>(security, "_blackboxRelayEnabled"));
        Assert.False(GetPrivateField<bool>(security, "_dkgRelayEnabled"));
        Assert.Contains("Strict Offline", security.InstallStatusText, StringComparison.OrdinalIgnoreCase);

        Assert.False(await security.TryEnsureBlackboxDashboardRunningAsync());
    }

    [Fact]
    public async Task Offline_ai_analyst_dkg_working_and_shared_memory_actions_make_zero_requests()
    {
        ActivateOffline();
        using var trap = new LoopbackHttpTrap();
        Environment.SetEnvironmentVariable("LOCKTIER_DKG_URL", $"http://127.0.0.1:{trap.Port}");
        var timers = new StubTimerFactory();
        using var monitor = new ConnectionMonitor(new StubSnapshotSource(), timers);
        using var analyst = new AiAnalystPageViewModel(
            monitor,
            new StubProtector(),
            timers,
            new StubUserInteraction(confirmResult: false));
        analyst.SelectedFinding = new AiFinding
        {
            Summary = "Suspicious outbound connection to c2.example.org",
            Severity = "high",
            Status = "SUSPICIOUS",
            AnalysisTimestampUtc = DateTimeOffset.UtcNow,
            RecommendedActions = ["Block the destination"],
        };
        analyst.LastDkgAssetName = "locktier-ai-test-asset";

        await analyst.SaveSelectedFindingToDkgWmCommand.ExecuteAsync(null);
        Assert.Contains("Strict Offline", analyst.DkgMemoryStatusText, StringComparison.OrdinalIgnoreCase);

        await analyst.ShareLastFindingToDkgSwmCommand.ExecuteAsync(null);
        Assert.Contains("Strict Offline", analyst.DkgMemoryStatusText, StringComparison.OrdinalIgnoreCase);

        await Task.Delay(100);
        Assert.Equal(0, trap.ConnectionCount);
    }

    private static T GetPrivateField<T>(object target, string name) =>
        (T)target.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(target)!;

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

    private sealed class RecordingBlackboxHandler(bool report) : HttpMessageHandler
    {
        private int _requestCount;
        private int _syncRequestCount;
        private int _settingsWriteCount;
        private bool _report = report;

        public int SyncRequestCount => Volatile.Read(ref _syncRequestCount);

        public int SettingsWriteCount => Volatile.Read(ref _settingsWriteCount);

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _requestCount);
            var path = request.RequestUri?.AbsolutePath ?? string.Empty;
            if (request.Method == HttpMethod.Post && path.Contains("sync", StringComparison.OrdinalIgnoreCase))
            {
                Interlocked.Increment(ref _syncRequestCount);
                return JsonResponse("""{"ok":false,"message":"offline test"}""");
            }

            if (request.Method == HttpMethod.Get && path == "/api/session")
            {
                return JsonResponse("""{"token":"test-token"}""");
            }

            if (request.Method == HttpMethod.Post && path == "/api/settings")
            {
                Interlocked.Increment(ref _settingsWriteCount);
                var body = request.Content is null
                    ? string.Empty
                    : await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                var patch = JsonNode.Parse(body) as JsonObject;
                if (patch?["report"] is JsonValue val && val.TryGetValue<bool>(out var enabled))
                {
                    _report = enabled;
                }

                var reportLiteral = _report ? "true" : "false";
                return JsonResponse($$$"""{"ok":true,"settings":{"mode":"block","report":{{{reportLiteral}}}}}""");
            }

            if (path == "/api/settings")
            {
                var reportLiteral = _report ? "true" : "false";
                return JsonResponse($$$"""{"mode":"block","block_severity":"critical","report":{{{reportLiteral}}},"protected_paths":[],"categories":{}}""");
            }

            if (path == "/api/graph-status")
            {
                return JsonResponse("""{"mode":"block","node_reachable":true,"curated":10,"community":0,"findings_logged":0}""");
            }

            if (path == "/api/verified-sync")
            {
                return JsonResponse("""{"state":"ready","verified_rules":10,"lookups":{"state":"ready","label":"Ready","text":""}}""");
            }

            if (path == "/api/audit")
            {
                return JsonResponse("""{"entries":[],"total":0}""");
            }

            if (path == "/api/findings")
            {
                return JsonResponse("""{"findings":[],"total":0}""");
            }

            if (path == "/api/graph")
            {
                return JsonResponse("""{"threats":[],"total":0,"partial":false}""");
            }

            return JsonResponse("{}");
        }

        private static HttpResponseMessage JsonResponse(string json) =>
            new(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            };
    }

    private sealed class LoopbackHttpTrap : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;
        private int _connections;

        public LoopbackHttpTrap()
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _loop = Task.Run(AcceptLoopAsync);
        }

        public int Port { get; }

        public int ConnectionCount => Volatile.Read(ref _connections);

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
                }
                catch
                {
                    break;
                }

                Interlocked.Increment(ref _connections);
                _ = Task.Run(async () =>
                {
                    try
                    {
                        using (client)
                        using (var stream = client.GetStream())
                        {
                            var buffer = new byte[4096];
                            _ = await stream.ReadAsync(buffer, _cts.Token).ConfigureAwait(false);
                            var response = Encoding.ASCII.GetBytes(
                                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
                            await stream.WriteAsync(response, _cts.Token).ConfigureAwait(false);
                        }
                    }
                    catch
                    {
                    }
                });
            }
        }

        public void Dispose()
        {
            _cts.Cancel();
            try { _listener.Stop(); } catch { }
            try { _loop.Wait(500); } catch { }
            _cts.Dispose();
        }
    }

    private sealed class StubSnapshotSource : IConnectionSnapshotSource
    {
        public string Name => "fake";

        public TimeSpan PollInterval => TimeSpan.FromSeconds(1);

        public Task<ConnectionSnapshot> CaptureAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new ConnectionSnapshot
            {
                CapturedUtc = DateTimeOffset.UtcNow,
                Connections = [],
                ProcessCount = 0,
                SourceName = "fake",
            });
    }

    private sealed class StubThreatShareService : IServiceRequestClient
    {
        private int _sendCallCount;

        public int SendCallCount => Volatile.Read(ref _sendCallCount);

        public Task<TResult> SendAsync<TResult>(string commandType, object? payload, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _sendCallCount);
            if (typeof(TResult) == typeof(ThreatShareQueueStatus))
            {
                var status = new ThreatShareQueueStatus
                {
                    Pending = 0,
                    Submitted = 0,
                    TodaySubmitted = 0,
                    Items = [],
                };
                return Task.FromResult((TResult)(object)status);
            }

            throw new ServiceUnavailableException(IpcErrorCodes.NotSupported, $"Command not stubbed: {commandType}");
        }
    }

    private sealed class StubBlackboxDialogs : IBlackboxDialogService
    {
        public Task ShowSettingsAsync(BlackboxDashboardClient client, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task ShowLogAsync(string title, string text, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task<ThreatShareEnqueueRequest?> PromptManualThreatIndicatorAsync(CancellationToken cancellationToken) =>
            Task.FromResult<ThreatShareEnqueueRequest?>(null);

        public Task<ThreatShareVerifyRequest?> PromptVerifyThreatCandidateAsync(
            ThreatShareCandidate candidate,
            CancellationToken cancellationToken) =>
            Task.FromResult<ThreatShareVerifyRequest?>(null);
    }

    private sealed class StubUserInteraction(bool confirmResult) : IUserInteraction
    {
        public List<string> Confirmations { get; } = [];

        public Task<bool> ConfirmAsync(
            string title,
            string message,
            string confirmLabel,
            bool destructive,
            CancellationToken cancellationToken)
        {
            Confirmations.Add(title);
            return Task.FromResult(confirmResult);
        }

        public Task ShowMessageAsync(string title, string message, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task ShowDocumentAsync(string title, string document, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task<string?> PickSaveFileAsync(string suggestedFileName, string extension, string typeName, CancellationToken cancellationToken) =>
            Task.FromResult<string?>(null);

        public Task<string?> PickOpenFileAsync(string title, string extension, string typeName, CancellationToken cancellationToken) =>
            Task.FromResult<string?>(null);

        public Task<string?> PickFolderAsync(string title, CancellationToken cancellationToken) =>
            Task.FromResult<string?>(null);

        public Task CopyTextAsync(string text, CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public Task OpenExternalAsync(string url, CancellationToken cancellationToken) =>
            Task.CompletedTask;
    }

    private sealed class StubSecurityDialogs : ISecurityDialogService
    {
        public Task<ReputationSettings?> EditReputationAsync(
            ReputationSettings current,
            CancellationToken cancellationToken) =>
            Task.FromResult<ReputationSettings?>(null);

        public Task<CommunityFeedSettings?> EditCommunityAsync(
            CommunityFeedSettings current,
            CancellationToken cancellationToken) =>
            Task.FromResult<CommunityFeedSettings?>(null);

        public Task<bool?> ChooseAgentHookInstallationAsync(CancellationToken cancellationToken) =>
            Task.FromResult<bool?>(null);
    }

    private sealed class StubProtector : IApiKeyProtector
    {
        public string Protect(string plaintext) => plaintext;

        public string Unprotect(string ciphertext) => ciphertext;
    }

    private sealed class StubShellActions : IShellActions
    {
        public void Restart()
        {
        }

        public void Shutdown()
        {
        }
    }

    private sealed class StubTimerFactory : IUiTimerFactory
    {
        public IUiTimer Create(TimeSpan interval) => new StubTimer(interval);

        private sealed class StubTimer(TimeSpan interval) : IUiTimer
        {
            public TimeSpan Interval { get; set; } = interval;

            public bool IsEnabled { get; private set; }

            event EventHandler? IUiTimer.Tick
            {
                add { }
                remove { }
            }

            public void Start() => IsEnabled = true;

            public void StopTimer() => IsEnabled = false;

            public void Dispose() => StopTimer();
        }
    }
}
