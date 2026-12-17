// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.CompilerServices;
using Ironshroud.Contracts.Firewall;
using Ironshroud.Infrastructure.Linux.Nft;

namespace Ironshroud.Infrastructure.Linux.Nft.Tests;

public sealed class NftEnforcementSupervisorTests
{
    private static readonly DateTimeOffset Start = new(2026, 11, 12, 12, 0, 0, TimeSpan.Zero);

    private sealed class Harness : IDisposable
    {
        public TempDirectory Dir { get; } = new();

        public FakeNftRunner Nft { get; } = new();

        public FakeCgroupFs Fs { get; } = new();

        public CollectingSink Sink { get; } = new();

        public ManualTimeProvider Time { get; } = new(Start);

        public List<string> Log { get; } = [];

        public NftFirewallPolicyAdapter Adapter { get; }

        public Harness()
        {
            Fs.AppPaths["/usr/bin/curl"] = "/usr/bin/curl";
            Fs.Cgroups.Add("system.slice/cron.service");
            Fs.Processes[500] = ("/usr/bin/curl", "system.slice/cron.service");
            Adapter = new NftFirewallPolicyAdapter(new NftEnginePaths(Path.Combine(Dir.Path, "filter")), new NftTable(Nft), new AppCgroupManager(Fs), Sink, () => true, Time);
        }

        public NftEnforcementSupervisor Supervisor(Func<NftTraceMonitor>? trace = null) =>
            new(Adapter, new NftTable(Nft), trace, Log.Add, Time)
            {
                AttributionInterval = TimeSpan.FromMilliseconds(20),
                WatchInterval = TimeSpan.FromMilliseconds(20),
                TraceRestartDelay = TimeSpan.FromMilliseconds(5),
            };

        public void Dispose()
        {
            Adapter.Dispose();
            Dir.Dispose();
        }
    }

    [Fact]
    public async Task Watcher_republishes_when_the_table_vanishes_and_attribution_reports_system_service_moves()
    {
        using var h = new Harness();
        await h.Adapter.UpsertOwnedRuleAsync(Specs.Block("/usr/bin/curl"), CancellationToken.None);
        var supervisor = h.Supervisor();

        // Table intact: nothing to do.
        Assert.False(await supervisor.WatchOnceAsync(CancellationToken.None));

        // Someone flushed the ruleset.
        h.Nft.TableGeneration = null;
        Assert.True(await supervisor.WatchOnceAsync(CancellationToken.None));
        Assert.NotNull(h.Nft.TableGeneration);
        Assert.Equal(1, supervisor.Republishes);
        Assert.Equal(1, supervisor.Degradations);
        Assert.Contains(h.Log, line => line.Contains("disappeared", StringComparison.Ordinal) && line.Contains("enforcement degraded", StringComparison.Ordinal));
        Assert.Contains(h.Log, line => line.StartsWith("Republished table inet ironshroud generation", StringComparison.Ordinal) && line.EndsWith("enforcement verified.", StringComparison.Ordinal));
        Assert.Equal(FilterEnforcementState.Verified, h.Adapter.Enforcement!.State);
        Assert.Equal(2, h.Adapter.Enforcement.AckedGeneration);

        // nft itself gone: degraded at once, nothing republished.
        h.Nft.ListFailure = new System.ComponentModel.Win32Exception(2, "No such file or directory");
        Assert.False(await supervisor.WatchOnceAsync(CancellationToken.None));
        Assert.Equal(FilterEnforcementState.Degraded, h.Adapter.Enforcement!.State);
        Assert.False(h.Adapter.Enforcement.Connected);
        Assert.Contains(h.Log, line => line.Contains("nft is unavailable", StringComparison.Ordinal) && line.Contains("enforcement degraded", StringComparison.Ordinal));
        h.Nft.ListFailure = null;
        Assert.False(await supervisor.WatchOnceAsync(CancellationToken.None));

        // A new curl process appears in a system service between polls: the 1 s loop herds and reports it.
        h.Fs.Processes[501] = ("/usr/bin/curl", "system.slice/cron.service");
        Assert.True(supervisor.AttributeOnce());
        Assert.StartsWith("ironshroud.slice/a-", h.Fs.Processes[501].Cgroup, StringComparison.Ordinal);
        Assert.Contains(h.Log, line => line.Contains("pid 501 (/usr/bin/curl) moved from SystemService cgroup system.slice/cron.service", StringComparison.Ordinal));
    }

    [Fact]
    public async Task External_table_delete_is_degraded_with_the_reason_never_read_back_and_restored_within_one_tick()
    {
        using var h = new Harness();
        var spec = Specs.Block("/usr/bin/curl");
        await h.Adapter.UpsertOwnedRuleAsync(spec, CancellationToken.None);
        var supervisor = h.Supervisor();

        h.Nft.TableGeneration = null; // sudo nft delete table inet ironshroud

        var capabilities = await h.Adapter.GetCapabilitiesAsync(CancellationToken.None);
        Assert.Equal(FirewallCapabilityStatus.Degraded, capabilities.Status);
        Assert.False(capabilities.FilterEnforcement!.Connected);
        Assert.Contains("nft table inet ironshroud missing (removed externally", capabilities.Reason, StringComparison.Ordinal);
        var verify = await h.Adapter.VerifyAsync(spec, CancellationToken.None);
        Assert.False(verify.NftRuleReadBack);
        Assert.False(verify.EnforcementVerified);
        Assert.NotEqual(RuleState.Applied, Assert.Single(await h.Adapter.ListOwnedRulesAsync(CancellationToken.None)).State);

        Assert.True(await supervisor.WatchOnceAsync(CancellationToken.None));

        var back = await h.Adapter.GetCapabilitiesAsync(CancellationToken.None);
        Assert.Equal(FirewallCapabilityStatus.Available, back.Status);
        Assert.Null(back.Reason);
        Assert.True((await h.Adapter.VerifyAsync(spec, CancellationToken.None)).NftRuleReadBack);
        Assert.Equal(RuleState.Applied, Assert.Single(await h.Adapter.ListOwnedRulesAsync(CancellationToken.None)).State);
    }

    [Fact]
    public async Task Flushed_table_that_keeps_its_generation_comment_is_detected_as_modified_and_republished()
    {
        using var h = new Harness();
        var spec = Specs.Block("/usr/bin/curl");
        await h.Adapter.UpsertOwnedRuleAsync(spec, CancellationToken.None);
        var supervisor = h.Supervisor();
        Assert.False(await supervisor.WatchOnceAsync(CancellationToken.None));

        h.Nft.RulesFlushed = true; // sudo nft flush table inet ironshroud: generation comment stays, rules are gone

        var capabilities = await h.Adapter.GetCapabilitiesAsync(CancellationToken.None);
        Assert.Equal(FirewallCapabilityStatus.Degraded, capabilities.Status);
        Assert.Equal(FilterEnforcementState.Degraded, capabilities.FilterEnforcement!.State);
        Assert.Contains("modified externally", capabilities.Reason, StringComparison.Ordinal);
        Assert.False((await h.Adapter.VerifyAsync(spec, CancellationToken.None)).NftRuleReadBack);

        Assert.True(await supervisor.WatchOnceAsync(CancellationToken.None));
        Assert.Equal(1, supervisor.Republishes);
        Assert.Contains(h.Log, line => line.Contains("modified externally", StringComparison.Ordinal) && line.Contains("republishing", StringComparison.Ordinal));
        Assert.False(h.Nft.RulesFlushed);
        var back = await h.Adapter.GetCapabilitiesAsync(CancellationToken.None);
        Assert.Equal(FirewallCapabilityStatus.Available, back.Status);
        Assert.Equal(FilterEnforcementState.Verified, back.FilterEnforcement!.State);
        Assert.False(await supervisor.WatchOnceAsync(CancellationToken.None));
    }

    [Fact]
    public async Task Table_without_owned_rules_is_not_reported_modified_and_never_republished_in_a_loop()
    {
        using var h = new Harness();
        var spec = Specs.Block("/usr/bin/curl");
        await h.Adapter.UpsertOwnedRuleAsync(spec, CancellationToken.None);
        await h.Adapter.RemoveOwnedRuleAsync(spec.ManagedRuleId, CancellationToken.None);
        var supervisor = h.Supervisor();

        h.Nft.RulesFlushed = true;

        Assert.False(await supervisor.WatchOnceAsync(CancellationToken.None));
        Assert.Equal(0, supervisor.Republishes);
        Assert.Equal(FilterEnforcementState.Verified, (await h.Adapter.RefreshAsync(CancellationToken.None)).State);
    }

    [Fact]
    public async Task Run_publishes_at_start_runs_the_trace_monitor_and_tears_down_on_stop()
    {
        using var h = new Harness();
        await h.Adapter.UpsertOwnedRuleAsync(Specs.Block("/usr/bin/curl"), CancellationToken.None);
        var starts = 0;
        var supervisor = h.Supervisor(() =>
        {
            starts++;
            return new NftTraceMonitor(new EmptySource(), new NoLookup(), h.Adapter.DescribeRuleApp, h.Sink, h.Time);
        });

        using var cts = new CancellationTokenSource();
        var run = supervisor.RunAsync(cts.Token);
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while ((supervisor.AttributionPasses < 2 || starts < 2) && DateTime.UtcNow < deadline)
        {
            await Task.Delay(10);
        }

        cts.Cancel();
        await run;

        Assert.True(supervisor.StartGeneration > 0);
        Assert.True(starts >= 2, "trace monitor is restarted after it exits");
        Assert.True(supervisor.AttributionPasses >= 2);
        Assert.Null(h.Nft.TableGeneration);
        Assert.DoesNotContain(h.Fs.Cgroups, cgroup => cgroup.StartsWith("ironshroud.slice", StringComparison.Ordinal));
        Assert.Equal("system.slice/cron.service", h.Fs.Processes[500].Cgroup);
        Assert.Contains(h.Log, line => line.StartsWith("Published table inet ironshroud generation", StringComparison.Ordinal) && line.Contains("enforcement verified", StringComparison.Ordinal));
        Assert.Contains(h.Log, line => line.StartsWith("Enforcement limitation: Attribution is a 1 s loop", StringComparison.Ordinal));
        Assert.Contains(h.Log, line => line.StartsWith("Removed table inet ironshroud", StringComparison.Ordinal));
    }

    // PR #276 review, LNX-2: an unexpected loop fault must still run every teardown step.

    [Fact]
    public async Task Attribution_loop_fault_still_tears_down_table_cgroups_and_layer()
    {
        using var h = new Harness();
        await h.Adapter.UpsertOwnedRuleAsync(Specs.Block("/usr/bin/curl"), CancellationToken.None);
        var layer = new RecordingLayer { Active = true };
        h.Adapter.VerdictLayer = layer;
        var supervisor = new NftEnforcementSupervisor(h.Adapter, new NftTable(h.Nft), null, layer, h.Log.Add, h.Time)
        {
            AttributionInterval = TimeSpan.FromMilliseconds(10),
            WatchInterval = TimeSpan.FromSeconds(30),
        };
        h.Fs.ListPidsFailure = new InvalidOperationException("simulated attribution fault");

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var fault = await Record.ExceptionAsync(() => supervisor.RunAsync(cts.Token));

        Assert.False(cts.IsCancellationRequested, "the loop fault, not the timeout, must end the run");
        // docs/LINUX_EBPF.md §12: systemd restarts a faulted daemon, so the connect-time layer is handed
        // over (left attached for the next daemon), not detached; the table and cgroups are torn down.
        Assert.True(layer.HandedOver, "BPF layer handed over to the restarted daemon");
        Assert.False(layer.Stopped, "BPF layer must not be detached on a fault");
        Assert.Null(h.Nft.TableGeneration);
        Assert.DoesNotContain(h.Fs.Cgroups, cgroup => cgroup.StartsWith("ironshroud.slice", StringComparison.Ordinal));
        Assert.Equal("system.slice/cron.service", h.Fs.Processes[500].Cgroup);
        Assert.Contains(h.Log, line => line.Contains("simulated attribution fault", StringComparison.Ordinal));
        Assert.NotNull(fault);
    }

    [Fact]
    public async Task Watcher_loop_fault_still_tears_down()
    {
        using var h = new Harness();
        await h.Adapter.UpsertOwnedRuleAsync(Specs.Block("/usr/bin/curl"), CancellationToken.None);
        var supervisor = new NftEnforcementSupervisor(h.Adapter, new NftTable(h.Nft), null, null, h.Log.Add, h.Time)
        {
            AttributionInterval = TimeSpan.FromSeconds(30),
            WatchInterval = TimeSpan.FromMilliseconds(10),
        };
        h.Nft.ListFailure = new InvalidOperationException("simulated watcher fault");

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await Record.ExceptionAsync(() => supervisor.RunAsync(cts.Token));

        Assert.False(cts.IsCancellationRequested);
        Assert.Contains(h.Nft.Calls, call => string.Join(' ', call.Args) == "delete table inet ironshroud");
        Assert.DoesNotContain(h.Fs.Cgroups, cgroup => cgroup.StartsWith("ironshroud.slice", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Events_loop_fault_still_tears_down()
    {
        using var h = new Harness();
        var layer = new RecordingLayer { Active = true, EventsFailure = new InvalidOperationException("simulated events fault") };
        h.Adapter.VerdictLayer = layer;
        var supervisor = new NftEnforcementSupervisor(h.Adapter, new NftTable(h.Nft), null, layer, h.Log.Add, h.Time)
        {
            AttributionInterval = TimeSpan.FromSeconds(30),
            WatchInterval = TimeSpan.FromSeconds(30),
        };

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await Record.ExceptionAsync(() => supervisor.RunAsync(cts.Token));

        Assert.False(cts.IsCancellationRequested);
        Assert.True(layer.HandedOver);
        Assert.False(layer.Stopped);
        Assert.Null(h.Nft.TableGeneration);
    }

    [Fact]
    public async Task Trace_loop_fault_still_tears_down()
    {
        using var h = new Harness();
        var supervisor = h.Supervisor(() => throw new ArgumentException("simulated trace fault"));

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await Record.ExceptionAsync(() => supervisor.RunAsync(cts.Token));

        Assert.False(cts.IsCancellationRequested);
        Assert.Null(h.Nft.TableGeneration);
        Assert.Contains(h.Log, line => line.Contains("simulated trace fault", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Teardown_step_failure_does_not_skip_the_other_steps_and_is_reported()
    {
        using var h = new Harness();
        await h.Adapter.UpsertOwnedRuleAsync(Specs.Block("/usr/bin/curl"), CancellationToken.None);
        var layer = new RecordingLayer { Active = true, StopFailure = new NotSupportedException("simulated bpf stop failure") };
        h.Adapter.VerdictLayer = layer;
        var supervisor = new NftEnforcementSupervisor(h.Adapter, new NftTable(h.Nft), null, layer, h.Log.Add, h.Time)
        {
            AttributionInterval = TimeSpan.FromSeconds(30),
            WatchInterval = TimeSpan.FromSeconds(30),
        };

        using var cts = new CancellationTokenSource();
        var run = supervisor.RunAsync(cts.Token);
        await Task.Delay(50);
        await cts.CancelAsync();
        await run;

        Assert.True(layer.Stopped);
        Assert.Null(h.Nft.TableGeneration);
        Assert.DoesNotContain(h.Fs.Cgroups, cgroup => cgroup.StartsWith("ironshroud.slice", StringComparison.Ordinal));
        Assert.Equal("system.slice/cron.service", h.Fs.Processes[500].Cgroup);
        Assert.Contains(h.Log, line => line.Contains("simulated bpf stop failure", StringComparison.Ordinal));
    }

    private sealed class EmptySource : INftTraceSource
    {
        public async IAsyncEnumerable<string> ReadLinesAsync([EnumeratorCancellation] CancellationToken ct)
        {
            await Task.Yield();
            yield break;
        }
    }

    private sealed class NoLookup : ISocketOwnerLookup
    {
        public SocketOwner? FindOwner(string protocol, string localAddress, int localPort) => null;
    }
}
