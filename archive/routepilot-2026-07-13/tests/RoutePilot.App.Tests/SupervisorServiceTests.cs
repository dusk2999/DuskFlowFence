using RoutePilot.App.Services;
using RoutePilot.Core.Models;
using RoutePilot.Core.Services;

namespace RoutePilot.App.Tests;

[TestClass]
public sealed class SupervisorServiceTests
{
    [TestMethod]
    public async Task ReconcileOnceAsync_ExecutesRemoveBeforeAdd_WhenRouteIdentityChanges()
    {
        var node = NodeConfig.Create("node", "node.example", 443);
        var config = new RoutePilotConfig
        {
            HotspotInterfaceIndex = 23,
            StoreMode = RouteStoreMode.PersistentStore,
            Nodes = [node],
            ManagedRoutes =
            [
                new ManagedRouteRecord(node.Id, "203.0.113.10/32", 22, "192.168.43.1", RouteStoreMode.ActiveStore, DateTimeOffset.UnixEpoch)
            ]
        };
        var executor = new RecordingRouteCommandExecutor();
        var supervisor = new SupervisorService(executor, new StaticResolver(["203.0.113.10"]));

        await supervisor.ReconcileOnceAsync(config, "192.168.43.2", CancellationToken.None);

        CollectionAssert.AreEqual(new[] { "remove", "add" }, executor.Calls.Select(call => call.Kind).ToArray());
    }

    [TestMethod]
    public async Task ReconcileOnceAsync_KeepsManagedRoute_WhenRemoveFails()
    {
        var node = NodeConfig.Create("node", "node.example", 443);
        var stale = new ManagedRouteRecord(node.Id, "203.0.113.10/32", 22, "192.168.43.1", RouteStoreMode.ActiveStore, DateTimeOffset.UnixEpoch);
        var config = new RoutePilotConfig
        {
            Nodes = [node with { Enabled = false }],
            ManagedRoutes = [stale]
        };
        var executor = new RecordingRouteCommandExecutor { RemoveResult = new PowerShellResult(1, "", "route missing") };
        var supervisor = new SupervisorService(executor, new StaticResolver([]));

        await supervisor.ReconcileOnceAsync(config, "192.168.43.1", CancellationToken.None);

        CollectionAssert.AreEqual(new[] { stale }, config.ManagedRoutes.ToArray());
    }

    [TestMethod]
    public async Task ReconcileOnceAsync_RemovesOnlyExactManagedRoute_WhenRemoveSucceeds()
    {
        var node = NodeConfig.Create("node", "node.example", 443);
        var stale = new ManagedRouteRecord(node.Id, "203.0.113.10/32", 22, "192.168.43.1", RouteStoreMode.ActiveStore, DateTimeOffset.UnixEpoch);
        var desired = new ManagedRouteRecord(node.Id, "203.0.113.10/32", 23, "192.168.43.2", RouteStoreMode.PersistentStore, DateTimeOffset.UnixEpoch);
        var config = new RoutePilotConfig
        {
            HotspotInterfaceIndex = 23,
            StoreMode = RouteStoreMode.PersistentStore,
            Nodes = [node],
            ManagedRoutes = [stale, desired]
        };
        var executor = new RecordingRouteCommandExecutor();
        var supervisor = new SupervisorService(executor, new StaticResolver(["203.0.113.10"]));

        await supervisor.ReconcileOnceAsync(config, "192.168.43.2", CancellationToken.None);

        CollectionAssert.AreEqual(new[] { desired }, config.ManagedRoutes.ToArray());
    }

    [TestMethod]
    public async Task Start_ContinuesLoopAndStopsCleanly_WhenTickFails()
    {
        var node = NodeConfig.Create("node", "node.example", 443);
        var config = new RoutePilotConfig
        {
            SupervisorIntervalSeconds = 3,
            HotspotInterfaceIndex = 23,
            Nodes = [node]
        };
        var supervisor = new SupervisorService(
            new RecordingRouteCommandExecutor(),
            new ThrowingResolver(new InvalidOperationException("resolver down")));

        supervisor.Start(config, () => "192.168.43.1");
        try
        {
            await WaitUntilAsync(
                () => supervisor.LastStatus.Contains("后台监控轮询失败", StringComparison.OrdinalIgnoreCase),
                TimeSpan.FromSeconds(5));

            Assert.IsTrue(supervisor.IsRunning);
            StringAssert.Contains(supervisor.LastStatus, "resolver down");

            await supervisor.StopAsync();

            Assert.IsFalse(supervisor.IsRunning);
            Assert.AreEqual("已停止", supervisor.LastStatus);
        }
        finally
        {
            if (supervisor.IsRunning)
            {
                await supervisor.StopAsync();
            }
        }
    }

    [TestMethod]
    public async Task Start_ReportsChineseStatus_WhenHotspotGatewayIsUnavailable()
    {
        var config = new RoutePilotConfig
        {
            SupervisorIntervalSeconds = 3,
            HotspotInterfaceIndex = 23
        };
        var supervisor = new SupervisorService(new RecordingRouteCommandExecutor(), new StaticResolver([]));

        supervisor.Start(config, () => null);
        try
        {
            await WaitUntilAsync(
                () => supervisor.LastStatus.Contains("手机热点网关不可用", StringComparison.OrdinalIgnoreCase),
                TimeSpan.FromSeconds(5));

            Assert.IsTrue(supervisor.IsRunning);
        }
        finally
        {
            if (supervisor.IsRunning)
            {
                await supervisor.StopAsync();
            }
        }
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        var start = DateTimeOffset.UtcNow;
        while (DateTimeOffset.UtcNow - start < timeout)
        {
            if (condition())
            {
                return;
            }

            await Task.Delay(50);
        }

        Assert.Fail("Condition was not met before timeout.");
    }

    private sealed class StaticResolver : INodeAddressResolver
    {
        private readonly IReadOnlyList<string> _ips;

        public StaticResolver(IReadOnlyList<string> ips)
        {
            _ips = ips;
        }

        public Task<IReadOnlyList<string>> ResolveAsync(string host, CancellationToken cancellationToken)
            => Task.FromResult(_ips);
    }

    private sealed class ThrowingResolver : INodeAddressResolver
    {
        private readonly Exception _exception;

        public ThrowingResolver(Exception exception)
        {
            _exception = exception;
        }

        public Task<IReadOnlyList<string>> ResolveAsync(string host, CancellationToken cancellationToken)
            => Task.FromException<IReadOnlyList<string>>(_exception);
    }

    private sealed class RecordingRouteCommandExecutor : IRouteCommandExecutor
    {
        public List<RouteCall> Calls { get; } = [];
        public PowerShellResult AddResult { get; set; } = new(0, "", "");
        public PowerShellResult RemoveResult { get; set; } = new(0, "", "");

        public Task<PowerShellResult> AddRouteAsync(string destinationPrefix, int interfaceIndex, string nextHop, RouteStoreMode storeMode, CancellationToken cancellationToken)
        {
            Calls.Add(new RouteCall("add", destinationPrefix, interfaceIndex, nextHop, storeMode));
            return Task.FromResult(AddResult);
        }

        public Task<PowerShellResult> RemoveRouteAsync(string destinationPrefix, int interfaceIndex, string nextHop, RouteStoreMode storeMode, CancellationToken cancellationToken)
        {
            Calls.Add(new RouteCall("remove", destinationPrefix, interfaceIndex, nextHop, storeMode));
            return Task.FromResult(RemoveResult);
        }
    }

    private sealed record RouteCall(string Kind, string DestinationPrefix, int InterfaceIndex, string NextHop, RouteStoreMode StoreMode);
}
