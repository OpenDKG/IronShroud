// SPDX-License-Identifier: GPL-3.0-or-later
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using LockTier.Contracts;
using LockTier.Contracts.Neural;
using LockTier.Core;
using LockTier.Presentation;
using Xunit;
using Xunit.Abstractions;

namespace LockTier.Presentation.Tests;

[Collection("R112DWarmEndpoint")]
public sealed class R112DOfflineAndStressTests
{
    private readonly ITestOutputHelper _output;

    public R112DOfflineAndStressTests(ITestOutputHelper output)
    {
        _output = output;
    }

    private static async Task AssertOfflineWarmEscalationBlockedAsync(Action activateOffline, Action restore)
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var externalServer = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, """{"riskScore":0.99,"advisory":true,"highConfidence":true,"family":"clickfix_lure","concepts":["clickfix_pipe_or_lure"],"judgeVersion":"edge-test","tier":"enterprise"}"""));
            await using var warmServer = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.EscalationScoreJson));
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            R112DTestSupport.WriteDescriptor(descriptorPath, warmServer.Port);

            var previousOffline = Environment.GetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable);
            var previousOfflineConfig = Environment.GetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable);
            var previousEdgeUrl = Environment.GetEnvironmentVariable("LOCKTIER_NEURAL_EDGE_URL");
            var previousLoader = LockTierGuardModeStore.ManagedPolicyLoaderForTests;
            try
            {
                Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, null);
                Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, null);
                Environment.SetEnvironmentVariable(
                    "LOCKTIER_NEURAL_EDGE_URL",
                    $"http://127.0.0.1:{externalServer.Port}/v1/neural/judge");
                activateOffline();

                var result = await NeuralGuardClient.TryScoreViaRunningSidecarAsync(
                    R112DTestSupport.NewEvent(),
                    timeoutMs: 500,
                    descriptorPath: descriptorPath);

                Assert.NotNull(result);
                Assert.False(result!.EdgeVerified);
                Assert.Null(result.EscalationPayload);
                Assert.Equal("clickfix_lolbin", result.Family);
                Assert.Equal(0.62f, result.RiskScore, 3);
                Assert.Equal(1, warmServer.RequestCount);
                Assert.Equal(0, externalServer.RequestCount);
            }
            finally
            {
                restore();
                LockTierGuardModeStore.ManagedPolicyLoaderForTests = previousLoader;
                Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, previousOffline);
                Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, previousOfflineConfig);
                Environment.SetEnvironmentVariable("LOCKTIER_NEURAL_EDGE_URL", previousEdgeUrl);
            }
        }
        finally
        {
            R112DTestSupport.ClearProcessResolverHook();
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task R112D_06_warm_pre_execution_blocks_edge_escalation_under_offline_env()
    {
        await AssertOfflineWarmEscalationBlockedAsync(
            () => Environment.SetEnvironmentVariable(StrictOfflineGate.OfflineEnvVariable, "1"),
            () => { });
    }

    [Fact]
    public async Task R112D_06_warm_pre_execution_blocks_edge_escalation_under_offline_config_file()
    {
        var configPath = Path.Combine(Path.GetTempPath(), $"r112d-offline-{Guid.NewGuid():N}.json");
        File.WriteAllText(configPath, """{"mode":"block","offlineMode":true}""", new UTF8Encoding(false));
        try
        {
            await AssertOfflineWarmEscalationBlockedAsync(
                () => Environment.SetEnvironmentVariable(StrictOfflineGate.ConfigPathEnvVariable, configPath),
                () => { });
        }
        finally
        {
            try { File.Delete(configPath); } catch { }
        }
    }

    [Fact]
    public async Task R112D_06_warm_pre_execution_blocks_edge_escalation_under_mdm_force_strict_offline()
    {
        await AssertOfflineWarmEscalationBlockedAsync(
            () => LockTierGuardModeStore.ManagedPolicyLoaderForTests = () => new EnterpriseManagedPolicy
            {
                IsEnforced = true,
                ForceStrictOffline = true,
                StatusMessage = "R112D test MDM strict offline",
            },
            () => { });
    }

    [Fact]
    public async Task R112D_06_non_loopback_edge_url_override_is_rejected_before_network()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            var identity = new NeuralGuardSettingsStore(root);
            identity.Save(new NeuralGuardSettings(Enabled: true, EdgeJudgeEnabled: true));
            using var client = new NeuralGuardClient(identity);
            var local = new NeuralScoreResult(
                0.62f,
                false,
                false,
                "clickfix_lolbin",
                ["remote_download_exec"],
                1.8f,
                new NeuralEscalationPayload("1.1.0", Convert.ToBase64String(new byte[128]), [0.025f], [0.5f]));

            var result = await client.TryEscalateToEdgeJudgeAsync(
                local,
                endpointOverride: "http://127.0.0.1@attacker.invalid:18797/v1/neural/judge");

            Assert.False(result.EdgeVerified);
            Assert.Null(result.EscalationPayload);
            Assert.Equal(local.RiskScore, result.RiskScore);
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task R112D_07_100_concurrent_warm_pre_execution_calls_are_bounded_and_fail_closed()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var fastServer = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.BenignScoreJson, DelayMs: 2));
            await using var slowServer = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.BenignScoreJson, DelayMs: 250));
            await using var errorServer = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(500, """{"error":"boom"}"""));
            await using var malformedServer = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, "{not-json"));
            await using var resetServer = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, string.Empty, ResetConnection: true));
            await using var wrongTokenServer = new LoopbackMockNeuralServer(req =>
                string.Equals(req.Token, R112DTestSupport.OtherValidToken, StringComparison.Ordinal)
                    ? new MockNeuralResponse(200, R112DTestSupport.BenignScoreJson)
                    : new MockNeuralResponse(401, """{"error":"unauthorized"}"""));

            var modes = new[] { "fast", "slow", "error", "malformed", "reset", "wrong-token" };
            var descriptors = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["fast"] = Path.Combine(root, "fast.json"),
                ["slow"] = Path.Combine(root, "slow.json"),
                ["error"] = Path.Combine(root, "error.json"),
                ["malformed"] = Path.Combine(root, "malformed.json"),
                ["reset"] = Path.Combine(root, "reset.json"),
                ["wrong-token"] = Path.Combine(root, "wrong-token.json"),
            };
            R112DTestSupport.WriteDescriptor(descriptors["fast"], fastServer.Port);
            R112DTestSupport.WriteDescriptor(descriptors["slow"], slowServer.Port);
            R112DTestSupport.WriteDescriptor(descriptors["error"], errorServer.Port);
            R112DTestSupport.WriteDescriptor(descriptors["malformed"], malformedServer.Port);
            R112DTestSupport.WriteDescriptor(descriptors["reset"], resetServer.Port);
            R112DTestSupport.WriteDescriptor(descriptors["wrong-token"], wrongTokenServer.Port);

            const int callCount = 100;

            async Task<(NeuralScoreResult?[] Results, double[] ElapsedMs, TimeSpan Overall)> RunBatchAsync()
            {
                var batchResults = new NeuralScoreResult?[callCount];
                var batchElapsed = new double[callCount];
                var batchErrors = new ConcurrentBag<Exception>();
                var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                var tasks = new Task[callCount];
                for (var i = 0; i < callCount; i++)
                {
                    var index = i;
                    var mode = modes[i % modes.Length];
                    tasks[i] = Task.Run(async () =>
                    {
                        await gate.Task;
                        var sw = Stopwatch.StartNew();
                        try
                        {
                            batchResults[index] = await NeuralGuardClient.TryScoreViaRunningSidecarAsync(
                                R112DTestSupport.NewEvent(),
                                timeoutMs: 90,
                                descriptorPath: descriptors[mode]);
                        }
                        catch (Exception ex)
                        {
                            batchErrors.Add(ex);
                        }
                        finally
                        {
                            sw.Stop();
                            batchElapsed[index] = sw.Elapsed.TotalMilliseconds;
                        }
                    });
                }

                var batchWatch = Stopwatch.StartNew();
                gate.SetResult();
                await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(10));
                batchWatch.Stop();
                Assert.Empty(batchErrors);
                return (batchResults, batchElapsed, batchWatch.Elapsed);
            }

            // Warm up JIT/JSON/ACL, SocketHttpHandler internals and ThreadPool worker growth with
            // the same Task.Run mixed workload before measuring handles, so one-time thread
            // creation is not miscounted as a per-call handle leak.
            _ = await RunBatchAsync();
            await Task.Delay(500);
            fastServer.ResetCounters();
            slowServer.ResetCounters();
            errorServer.ResetCounters();
            malformedServer.ResetCounters();
            resetServer.ResetCounters();
            wrongTokenServer.ResetCounters();
            GC.Collect();
            GC.WaitForPendingFinalizers();
            GC.Collect();
            var handlesBefore = Process.GetCurrentProcess().HandleCount;
            var threadsBefore = ThreadPool.ThreadCount;

            var (results, elapsedMs, overallElapsed) = await RunBatchAsync();
            var handlesImmediate = Process.GetCurrentProcess().HandleCount;
            // Allow server-side accepted sockets from timed-out slow requests to observe the
            // client close and exit their handler before measuring settled handle counts.
            await Task.Delay(400);
            GC.Collect();
            GC.WaitForPendingFinalizers();
            GC.Collect();
            var handlesAfter = Process.GetCurrentProcess().HandleCount;
            var threadsAfter = ThreadPool.ThreadCount;
            double[] Stats(string mode)
            {
                var values = Enumerable.Range(0, callCount)
                    .Where(i => modes[i % modes.Length] == mode)
                    .Select(i => elapsedMs[i])
                    .OrderBy(v => v)
                    .ToArray();
                return values;
            }

            static double Percentile(double[] sorted, double p)
            {
                if (sorted.Length == 0) return 0;
                var idx = (int)Math.Ceiling(p * sorted.Length) - 1;
                idx = Math.Clamp(idx, 0, sorted.Length - 1);
                return sorted[idx];
            }

            var allSorted = elapsedMs.OrderBy(v => v).ToArray();
            var slowSorted = Stats("slow");
            var fastSorted = Stats("fast");
            var metrics = new
            {
                calls = callCount,
                overallMs = Math.Round(overallElapsed.TotalMilliseconds, 1),
                p50Ms = Math.Round(Percentile(allSorted, 0.50), 1),
                p95Ms = Math.Round(Percentile(allSorted, 0.95), 1),
                maxMs = Math.Round(allSorted[^1], 1),
                fastP50Ms = Math.Round(Percentile(fastSorted, 0.50), 1),
                fastP95Ms = Math.Round(Percentile(fastSorted, 0.95), 1),
                fastMaxMs = Math.Round(fastSorted[^1], 1),
                slowP50Ms = Math.Round(Percentile(slowSorted, 0.50), 1),
                slowP95Ms = Math.Round(Percentile(slowSorted, 0.95), 1),
                slowMaxMs = Math.Round(slowSorted[^1], 1),
                handlesBefore,
                handlesImmediate,
                handlesAfter,
                handleDelta = handlesAfter - handlesBefore,
                threadPoolBefore = threadsBefore,
                threadPoolAfter = threadsAfter,
                requestCounts = new Dictionary<string, int>
                {
                    ["fast"] = fastServer.RequestCount,
                    ["slow"] = slowServer.RequestCount,
                    ["error"] = errorServer.RequestCount,
                    ["malformed"] = malformedServer.RequestCount,
                    ["reset"] = resetServer.RequestCount,
                    ["wrong-token"] = wrongTokenServer.RequestCount,
                },
            };
            var metricsJson = JsonSerializer.Serialize(metrics, R112DJson.Indented);
            _output.WriteLine(metricsJson);
            File.WriteAllText(
                Path.Combine(Path.GetTempPath(), "r112d-stress-metrics.json"),
                metricsJson,
                new UTF8Encoding(false));

            for (var i = 0; i < callCount; i++)
            {
                var mode = modes[i % modes.Length];
                if (mode == "fast")
                {
                    Assert.NotNull(results[i]);
                    Assert.Equal("benign", results[i]!.Family);
                }
                else
                {
                    Assert.Null(results[i]);
                }
            }

            Assert.True(slowSorted[^1] <= 400, $"Slow-sidecar timeout exceeded budget: max {slowSorted[^1]:F1} ms.");
            Assert.True(Percentile(slowSorted, 0.95) <= 220, $"Slow-sidecar p95 exceeded budget: {Percentile(slowSorted, 0.95):F1} ms.");
            Assert.True(overallElapsed < TimeSpan.FromSeconds(5), $"Concurrent batch took {overallElapsed.TotalSeconds:F1}s.");
            Assert.True(handlesAfter - handlesBefore <= 96, $"Handle count grew by {handlesAfter - handlesBefore}.");
        }
        finally
        {
            R112DTestSupport.ClearProcessResolverHook();
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task R112D_07_mcp_wrapper_fail_closed_on_slow_sidecar_timeout()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var slowServer = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.HighConfidenceScoreJson, DelayMs: 250));
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            R112DTestSupport.WriteDescriptor(descriptorPath, slowServer.Port);

            var failClosedGuard = new McpStdioWrapperGuard(
                stateDirectory: Path.Combine(root, "state-fail-closed"),
                neuralScorer: (ev, ct) => NeuralGuardClient.TryScoreViaRunningSidecarAsync(
                    ev,
                    timeoutMs: 45,
                    descriptorPath: descriptorPath,
                    ct: ct),
                neuralMode: "block",
                neuralTimeoutMs: 45,
                neuralFailClosedOnTimeout: true);

            var sw = Stopwatch.StartNew();
            var blocked = await failClosedGuard.EvaluateToolCallWithNeuralAsync(
                "fs",
                "read_file",
                "{\"path\":\"src/Program.cs\"}");
            sw.Stop();

            Assert.False(blocked.Allowed);
            Assert.Equal("LT-NEURAL-PREEXEC-TIMEOUT", blocked.RuleId);
            Assert.True(sw.ElapsedMilliseconds <= 400, $"Fail-closed timeout took {sw.ElapsedMilliseconds} ms.");

            var failOpenGuard = new McpStdioWrapperGuard(
                stateDirectory: Path.Combine(root, "state-fail-open"),
                neuralScorer: (ev, ct) => NeuralGuardClient.TryScoreViaRunningSidecarAsync(
                    ev,
                    timeoutMs: 45,
                    descriptorPath: descriptorPath,
                    ct: ct),
                neuralMode: "block",
                neuralTimeoutMs: 45,
                neuralFailClosedOnTimeout: false);

            var open = await failOpenGuard.EvaluateToolCallWithNeuralAsync(
                "fs",
                "read_file",
                "{\"path\":\"src/Program.cs\"}");
            Assert.True(open.Allowed);
        }
        finally
        {
            R112DTestSupport.ClearProcessResolverHook();
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task R112D_07_score_preexecution_instance_returns_null_without_sidecar_under_concurrency()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            using var client = new NeuralGuardClient(new NeuralGuardSettingsStore(root));
            var tasks = Enumerable.Range(0, 100)
                .Select(_ => client.ScorePreExecutionAsync(R112DTestSupport.NewEvent(), timeoutMs: 45))
                .ToArray();
            var results = await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(5));
            Assert.All(results, Assert.Null);
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task R112D_08_rejects_junction_and_symlink_descriptor_paths()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        string? junction = null;
        try
        {
            R112DTestSupport.EnableNeuraldProcessHook();
            await using var server = new LoopbackMockNeuralServer(_ =>
                new MockNeuralResponse(200, R112DTestSupport.BenignScoreJson));
            var targetDir = Directory.CreateDirectory(Path.Combine(root, "target")).FullName;
            var realDescriptor = Path.Combine(targetDir, "neurald-endpoint.json");
            R112DTestSupport.WriteDescriptor(realDescriptor, server.Port);

            var junctionCreated = false;
            junction = Path.Combine(root, "junction");
            if (OperatingSystem.IsWindows())
            {
                var psi = new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junction}\" \"{targetDir}\"")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                };
                using var proc = Process.Start(psi);
                if (proc is not null)
                {
                    proc.WaitForExit(5000);
                    junctionCreated = proc.ExitCode == 0 && Directory.Exists(junction);
                }
            }
            else
            {
                try
                {
                    Directory.CreateSymbolicLink(junction, targetDir);
                    junctionCreated = true;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
                {
                }
            }

            if (junctionCreated)
            {
                var viaJunction = await NeuralGuardClient.TryScoreViaRunningSidecarAsync(
                    R112DTestSupport.NewEvent(),
                    timeoutMs: 500,
                    descriptorPath: Path.Combine(junction, "neurald-endpoint.json"));
                Assert.Null(viaJunction);
                Assert.Equal(0, server.RequestCount);
            }

            var linkPath = Path.Combine(root, "link-descriptor.json");
            var linkCreated = false;
            try
            {
                File.CreateSymbolicLink(linkPath, realDescriptor);
                linkCreated = true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
            {
            }

            if (linkCreated)
            {
                var viaSymlink = await NeuralGuardClient.TryScoreViaRunningSidecarAsync(
                    R112DTestSupport.NewEvent(),
                    timeoutMs: 500,
                    descriptorPath: linkPath);
                Assert.Null(viaSymlink);
                Assert.Equal(0, server.RequestCount);
            }

            Assert.True(junctionCreated || linkCreated, "Test environment could not create a junction or symlink.");
        }
        finally
        {
            R112DTestSupport.ClearProcessResolverHook();
            if (junction is not null)
            {
                try
                {
                    if (Directory.Exists(junction))
                    {
                        Directory.Delete(junction);
                    }
                }
                catch
                {
                }
            }

            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Endpoint_descriptor_is_only_deleted_by_owning_sidecar_pid()
    {
        var root = R112DTestSupport.CreateHardenedRoot();
        try
        {
            var descriptorPath = Path.Combine(root, "neurald-endpoint.json");
            var ownerPid = Environment.ProcessId;
            var otherPid = ownerPid + 1000;
            File.WriteAllText(
                descriptorPath,
                $$"""{"port":54321,"token":"{{new string('a', 64)}}","processId":{{ownerPid}},"startedUtc":"{{DateTimeOffset.UtcNow:O}}"}""");
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(descriptorPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            // Disposing an unstarted client (e.g., CLI neural verify or helper client) must never touch an existing descriptor.
            using (var unstarted = new NeuralGuardClient())
            {
                unstarted.Stop();
            }
            Assert.True(File.Exists(descriptorPath));

            // Deleting with a mismatched PID must leave the live owner's descriptor intact.
            NeuralGuardClient.TryDeleteEndpointDescriptor(otherPid, descriptorPath);
            Assert.True(File.Exists(descriptorPath));

            // Deleting with the matching owning PID removes the descriptor cleanly.
            NeuralGuardClient.TryDeleteEndpointDescriptor(ownerPid, descriptorPath);
            Assert.False(File.Exists(descriptorPath));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }
}
