// SPDX-License-Identifier: GPL-3.0-or-later
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Threading.Channels;
using LockTier.Contracts.Monitoring;
using LockTier.Contracts.Neural;
using LockTier.Presentation;
using Xunit;

namespace LockTier.UI.Avalonia.Tests;

public sealed class R114ObserveConnectionsHardeningTests
{
    private static T Uninit<T>() => (T)RuntimeHelpers.GetUninitializedObject(typeof(T));

    private static void SetField(object target, string name, object? value)
    {
        var f = target.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)
            ?? throw new InvalidOperationException($"field {name} not found on {target.GetType().Name}");
        f.SetValue(target, value);
    }

    private static ConnectionRow Row(string app, string endpoint, string path = @"C:\Apps\app.exe")
    {
        var lc = new LiveConnection
        {
            AppDisplayName = app,
            AppPath = path,
            ProcessId = 1234,
            Protocol = TransportProtocol.Tcp,
            LocalEndpoint = "192.168.1.10:50000",
            RemoteEndpoint = endpoint,
            State = "Established",
            Direction = ConnectionDirection.Outbound,
            InterfaceName = "Ethernet",
            FirstObservedUtc = DateTimeOffset.UtcNow,
        };
        return new ConnectionRow(lc);
    }

    private static (LockTierNeuralDashboardPageViewModel Vm, Channel<NormalizedBehaviorEvent> Queue) CreateVmWithQueue()
    {
        var queue = Channel.CreateBounded<NormalizedBehaviorEvent>(new BoundedChannelOptions(512)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false,
        });
        var client = Uninit<NeuralGuardClient>();
        SetField(client, "_queue", queue);
        SetField(client, "_benignAllowlist", new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        SetField(client, "_sync", new object());
        SetField(client, "_sidecar", System.Diagnostics.Process.GetCurrentProcess());
        SetField(client, "_port", 45679);
        SetField(client, "_disposed", false);

        var vm = Uninit<LockTierNeuralDashboardPageViewModel>();
        SetField(vm, "_client", client);
        SetField(vm, "_observedFlows", new Dictionary<string, DateTimeOffset>(StringComparer.OrdinalIgnoreCase));
        SetField(vm, "_disposed", false);
        SetField(vm, "_neuralEnabled", true);
        SetField(vm, "_lastLiveHealthRefreshUtc", DateTimeOffset.UtcNow);
        return (vm, queue);
    }

    private static List<NormalizedBehaviorEvent> Drain(Channel<NormalizedBehaviorEvent> q)
    {
        var list = new List<NormalizedBehaviorEvent>();
        while (q.Reader.TryRead(out var ev)) list.Add(ev);
        return list;
    }

    [Fact]
    public void ObserveConnections_ignores_null_oversized_and_bare_ipv6_loopback_endpoints()
    {
        var (vm, queue) = CreateVmWithQueue();
        vm.ObserveConnections(new ConnectionRow[]
        {
            null!,
            Row("app", "::1"),
            Row("app2", "[::1]:443"),
            Row("app3", new string('a', 300) + ":443"),
            Row("app4", "bad host:443"),
            Row("app5", "localhost:3000"),
        });
        Assert.Empty(Drain(queue));

        vm.ObserveConnections(new[] { Row("app6", "203.0.113.10:443"), Row("app7", "10.0.0.5:443"), Row("app8", "[2606:4700:4700::1111]:8443"), Row("app9", "api.github.com:443") });
        var events = Drain(queue);
        Assert.Equal(4, events.Count);
        Assert.True(events[0].DestIsPublic);
        Assert.False(events[1].DestIsPublic);
        Assert.True(events[2].DestIsPublic);
        // Raw IP literals stay in Text and are omitted from Domain so DNS entropy does not misclassify them.
        Assert.Equal(string.Empty, events[2].Domain);
        Assert.Contains("2606:4700:4700::1111", events[2].Text, StringComparison.Ordinal);
        Assert.Equal(8443, events[2].DestPort);
        Assert.Equal("api.github.com", events[3].Domain);
    }

    [Fact]
    public void ObserveConnections_evicts_oldest_flow_instead_of_clearing_dedup_map()
    {
        var (vm, queue) = CreateVmWithQueue();
        for (var i = 0; i < 512; i++)
        {
            vm.ObserveConnections(new[] { Row("app" + i, $"198.51.100.{1 + (i % 250)}:{1000 + i}") });
            Drain(queue);
        }

        vm.ObserveConnections(new[] { Row("recent", "203.0.113.77:443") });
        Assert.Single(Drain(queue));

        vm.ObserveConnections(new[] { Row("recent", "203.0.113.77:443") });
        Assert.Empty(Drain(queue));
    }
}
