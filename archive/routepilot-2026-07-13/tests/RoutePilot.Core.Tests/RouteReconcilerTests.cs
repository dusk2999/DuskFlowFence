using RoutePilot.Core.Models;
using RoutePilot.Core.Services;

namespace RoutePilot.Core.Tests;

[TestClass]
public sealed class RouteReconcilerTests
{
    [TestMethod]
    public void Plan_ReturnsAddRoute_WhenNodeIpHasNoManagedRoute()
    {
        var node = NodeConfig.Create("node", "203.0.113.10", 443);
        var config = new RoutePilotConfig
        {
            HotspotInterfaceIndex = 22,
            StoreMode = RouteStoreMode.ActiveStore,
            Nodes = [node]
        };
        var input = new RouteReconciliationInput(
            config,
            HotspotGateway: "192.168.43.1",
            ResolvedNodeIps: new Dictionary<Guid, IReadOnlyList<string>> { [node.Id] = ["203.0.113.10"] },
            ExistingManagedRoutes: []);

        var operations = RouteReconciler.Plan(input);

        var add = AssertHasSingle<RouteOperation.AddRoute>(operations);
        Assert.AreEqual("203.0.113.10/32", add.DestinationPrefix);
        Assert.AreEqual(22, add.InterfaceIndex);
        Assert.AreEqual("192.168.43.1", add.NextHop);
    }

    [TestMethod]
    public void Plan_ReturnsRemoveRoute_WhenResolvedIpDisappears()
    {
        var node = NodeConfig.Create("node", "node.example", 443);
        var config = new RoutePilotConfig
        {
            HotspotInterfaceIndex = 22,
            Nodes = [node]
        };
        var stale = new ManagedRouteRecord(node.Id, "203.0.113.10/32", 22, "192.168.43.1", RouteStoreMode.ActiveStore, DateTimeOffset.UnixEpoch);
        var input = new RouteReconciliationInput(
            config,
            HotspotGateway: "192.168.43.1",
            ResolvedNodeIps: new Dictionary<Guid, IReadOnlyList<string>> { [node.Id] = ["198.51.100.20"] },
            ExistingManagedRoutes: [stale]);

        var operations = RouteReconciler.Plan(input);

        Assert.IsTrue(operations.OfType<RouteOperation.RemoveRoute>().Any(op => op.DestinationPrefix == "203.0.113.10/32"));
        Assert.IsTrue(operations.OfType<RouteOperation.AddRoute>().Any(op => op.DestinationPrefix == "198.51.100.20/32"));
    }

    [TestMethod]
    public void Plan_ReplacesManagedRoute_WhenExactRouteIdentityChanges()
    {
        var node = NodeConfig.Create("node", "203.0.113.10", 443);
        var config = new RoutePilotConfig
        {
            HotspotInterfaceIndex = 23,
            StoreMode = RouteStoreMode.PersistentStore,
            Nodes = [node]
        };
        var stale = new ManagedRouteRecord(node.Id, "203.0.113.10/32", 22, "192.168.43.1", RouteStoreMode.ActiveStore, DateTimeOffset.UnixEpoch);
        var input = new RouteReconciliationInput(
            config,
            HotspotGateway: "192.168.43.2",
            ResolvedNodeIps: new Dictionary<Guid, IReadOnlyList<string>> { [node.Id] = ["203.0.113.10"] },
            ExistingManagedRoutes: [stale]);

        var operations = RouteReconciler.Plan(input);

        var remove = AssertHasSingle<RouteOperation.RemoveRoute>(operations);
        Assert.AreEqual("203.0.113.10/32", remove.DestinationPrefix);
        Assert.AreEqual(22, remove.InterfaceIndex);
        Assert.AreEqual("192.168.43.1", remove.NextHop);
        Assert.AreEqual(RouteStoreMode.ActiveStore, remove.StoreMode);

        var add = AssertHasSingle<RouteOperation.AddRoute>(operations);
        Assert.AreEqual("203.0.113.10/32", add.DestinationPrefix);
        Assert.AreEqual(23, add.InterfaceIndex);
        Assert.AreEqual("192.168.43.2", add.NextHop);
        Assert.AreEqual(RouteStoreMode.PersistentStore, add.StoreMode);
    }

    [TestMethod]
    public void Plan_ReportsChineseWarning_WhenHotspotInterfaceIsMissing()
    {
        var node = NodeConfig.Create("node", "203.0.113.10", 443);
        var config = new RoutePilotConfig
        {
            Nodes = [node]
        };
        var input = new RouteReconciliationInput(
            config,
            HotspotGateway: "192.168.43.1",
            ResolvedNodeIps: new Dictionary<Guid, IReadOnlyList<string>> { [node.Id] = ["203.0.113.10"] },
            ExistingManagedRoutes: []);

        var operations = RouteReconciler.Plan(input);

        var warning = AssertHasSingle<RouteOperation.ReportWarning>(operations);
        Assert.AreEqual("未选择手机热点接口。", warning.Message);
    }

    [TestMethod]
    public void Plan_SkipsUnsafePrivateNodeIp()
    {
        var node = NodeConfig.Create("bad", "192.168.1.2", 443);
        var config = new RoutePilotConfig
        {
            HotspotInterfaceIndex = 22,
            Nodes = [node]
        };
        var input = new RouteReconciliationInput(
            config,
            HotspotGateway: "192.168.43.1",
            ResolvedNodeIps: new Dictionary<Guid, IReadOnlyList<string>> { [node.Id] = ["192.168.1.2"] },
            ExistingManagedRoutes: []);

        var operations = RouteReconciler.Plan(input);

        Assert.IsFalse(operations.OfType<RouteOperation.AddRoute>().Any());
        Assert.IsTrue(operations.OfType<RouteOperation.ReportWarning>().Any(w => w.Message.Contains("不安全", StringComparison.OrdinalIgnoreCase)));
    }

    [TestMethod]
    public void Plan_RemovesExistingManagedRoute_WhenResolvedIpBecomesUnsafe()
    {
        var node = NodeConfig.Create("bad", "192.168.1.2", 443);
        var config = new RoutePilotConfig
        {
            HotspotInterfaceIndex = 22,
            Nodes = [node]
        };
        var stale = new ManagedRouteRecord(node.Id, "192.168.1.2/32", 22, "192.168.43.1", RouteStoreMode.ActiveStore, DateTimeOffset.UnixEpoch);
        var input = new RouteReconciliationInput(
            config,
            HotspotGateway: "192.168.43.1",
            ResolvedNodeIps: new Dictionary<Guid, IReadOnlyList<string>> { [node.Id] = ["192.168.1.2"] },
            ExistingManagedRoutes: [stale]);

        var operations = RouteReconciler.Plan(input);

        Assert.HasCount(0, operations.OfType<RouteOperation.AddRoute>().ToList());
        AssertHasSingle<RouteOperation.RemoveRoute>(operations);
        Assert.IsTrue(operations.OfType<RouteOperation.ReportWarning>().Any(w => w.Message.Contains("不安全", StringComparison.OrdinalIgnoreCase)));
    }

    [TestMethod]
    public void Plan_ReturnsNoRouteOperations_WhenExactManagedRouteAlreadyExists()
    {
        var node = NodeConfig.Create("node", "203.0.113.10", 443);
        var config = new RoutePilotConfig
        {
            HotspotInterfaceIndex = 22,
            StoreMode = RouteStoreMode.ActiveStore,
            Nodes = [node]
        };
        var existing = new ManagedRouteRecord(node.Id, "203.0.113.10/32", 22, "192.168.43.1", RouteStoreMode.ActiveStore, DateTimeOffset.UnixEpoch);
        var input = new RouteReconciliationInput(
            config,
            HotspotGateway: "192.168.43.1",
            ResolvedNodeIps: new Dictionary<Guid, IReadOnlyList<string>> { [node.Id] = ["203.0.113.10"] },
            ExistingManagedRoutes: [existing]);

        var operations = RouteReconciler.Plan(input);

        Assert.HasCount(0, operations.OfType<RouteOperation.AddRoute>().ToList());
        Assert.HasCount(0, operations.OfType<RouteOperation.RemoveRoute>().ToList());
    }

    private static T AssertHasSingle<T>(IReadOnlyList<RouteOperation> operations)
        where T : RouteOperation
    {
        var matches = operations.OfType<T>().ToList();
        Assert.HasCount(1, matches);
        return matches[0];
    }
}
