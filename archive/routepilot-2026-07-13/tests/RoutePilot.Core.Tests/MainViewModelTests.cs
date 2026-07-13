using System.Collections.Specialized;
using RoutePilot.Core.Models;
using RoutePilot.Core.Services;
using RoutePilot.Core.ViewModels;

namespace RoutePilot.Core.Tests;

[TestClass]
public sealed class MainViewModelTests
{
    [TestMethod]
    public void Constructor_UsesChineseDefaultStatusAndUsageGuide()
    {
        var viewModel = new MainViewModel();

        Assert.AreEqual("RoutePilot 已就绪。", viewModel.StatusText);
        StringAssert.Contains(viewModel.UsageGuideText, "校园有线网");
        StringAssert.Contains(viewModel.UsageGuideText, "手机热点");
        StringAssert.Contains(viewModel.UsageGuideText, "管理员权限");
        StringAssert.Contains(viewModel.UsageGuideText, "v2rayN");
    }

    [TestMethod]
    public void AddNodeCommand_AddsEnabledNode()
    {
        var viewModel = new MainViewModel();
        viewModel.NewNodeName = "node";
        viewModel.NewNodeHost = "1.1.1.1";
        viewModel.NewNodePort = "443";

        viewModel.AddNodeCommand.Execute(null);

        Assert.HasCount(1, viewModel.Nodes);
        Assert.HasCount(1, viewModel.Config.Nodes);
        Assert.AreSame(viewModel.Config.Nodes[0], viewModel.Nodes[0]);
        Assert.AreEqual("node", viewModel.Config.Nodes[0].Name);
        Assert.AreEqual("1.1.1.1", viewModel.Config.Nodes[0].Host);
        Assert.AreEqual(443, viewModel.Config.Nodes[0].Port);
        Assert.IsTrue(viewModel.Config.Nodes[0].Enabled);
        Assert.AreEqual("已添加节点 node。", viewModel.StatusText);
    }

    [TestMethod]
    public void AddNodeCommand_UsesChineseValidationStatus_WhenRequiredFieldsAreMissing()
    {
        var viewModel = new MainViewModel();

        viewModel.AddNodeCommand.Execute(null);

        Assert.AreEqual("节点名称和主机不能为空。", viewModel.StatusText);
    }

    [TestMethod]
    public void RemoveSelectedNodeCommand_CanExecuteChanges_WhenSelectedNodeChanges()
    {
        var viewModel = CreateViewModelWithNode();
        var canExecuteChangedCount = 0;
        string? changedPropertyName = null;

        viewModel.RemoveSelectedNodeCommand.CanExecuteChanged += (_, _) => canExecuteChangedCount++;
        viewModel.PropertyChanged += (_, args) => changedPropertyName = args.PropertyName;

        Assert.IsFalse(viewModel.RemoveSelectedNodeCommand.CanExecute(null));

        viewModel.SelectedNode = viewModel.Config.Nodes[0];

        Assert.IsTrue(viewModel.RemoveSelectedNodeCommand.CanExecute(null));
        Assert.AreEqual(1, canExecuteChangedCount);
        Assert.AreEqual(nameof(MainViewModel.SelectedNode), changedPropertyName);
    }

    [TestMethod]
    public void RemoveSelectedNodeCommand_RemovesSelectedNode()
    {
        var viewModel = CreateViewModelWithNode();
        viewModel.SelectedNode = viewModel.Config.Nodes[0];

        viewModel.RemoveSelectedNodeCommand.Execute(null);

        Assert.HasCount(0, viewModel.Nodes);
        Assert.HasCount(0, viewModel.Config.Nodes);
        Assert.IsNull(viewModel.SelectedNode);
        Assert.IsFalse(viewModel.RemoveSelectedNodeCommand.CanExecute(null));
    }

    [TestMethod]
    public void Nodes_RaisesCollectionChanged_WhenNodesAreAddedAndRemoved()
    {
        var viewModel = new MainViewModel
        {
            NewNodeName = "node",
            NewNodeHost = "1.1.1.1",
            NewNodePort = "443"
        };
        var actions = new List<NotifyCollectionChangedAction>();
        viewModel.Nodes.CollectionChanged += (_, args) => actions.Add(args.Action);

        viewModel.AddNodeCommand.Execute(null);
        viewModel.SelectedNode = viewModel.Nodes[0];
        viewModel.RemoveSelectedNodeCommand.Execute(null);

        CollectionAssert.AreEqual(
            new[] { NotifyCollectionChangedAction.Add, NotifyCollectionChangedAction.Remove },
            actions);
    }

    [TestMethod]
    public void SetStatus_UpdatesStatusTextAndRaisesPropertyChanged()
    {
        var viewModel = new MainViewModel();
        string? changedPropertyName = null;
        viewModel.PropertyChanged += (_, args) => changedPropertyName = args.PropertyName;

        viewModel.SetStatus("Could not save configuration.");

        Assert.AreEqual("Could not save configuration.", viewModel.StatusText);
        Assert.AreEqual(nameof(MainViewModel.StatusText), changedPropertyName);
    }

    [TestMethod]
    public async Task LoadAsync_HydratesConfigAndObservableNodes()
    {
        var directory = Path.Combine(Path.GetTempPath(), $"routepilot-{Guid.NewGuid():N}");
        var path = Path.Combine(directory, "config.json");
        var node = NodeConfig.Create("loaded", "proxy.example", 443);
        var route = new ManagedRouteRecord(
            node.Id,
            "203.0.113.10/32",
            12,
            "192.168.137.1",
            RouteStoreMode.PersistentStore,
            DateTimeOffset.Parse("2026-06-18T00:00:00Z"));
        var savedConfig = new RoutePilotConfig
        {
            CampusInterfaceAlias = "Ethernet",
            CampusInterfaceIndex = 3,
            HotspotInterfaceAlias = "Wi-Fi",
            HotspotInterfaceIndex = 12,
            CampusMetric = 15,
            HotspotMetric = 95,
            StoreMode = RouteStoreMode.PersistentStore,
            DnsRefreshSeconds = 120,
            SupervisorIntervalSeconds = 42,
            RestoreOnGatewayChange = false,
            RestoreOnRouteLoss = false,
            Nodes = [node],
            ManagedRoutes = [route]
        };
        var viewModel = CreateViewModelWithNode();
        viewModel.SelectedNode = viewModel.Nodes[0];

        try
        {
            await ConfigStore.SaveAsync(path, savedConfig, CancellationToken.None);

            await viewModel.LoadAsync(path);

            Assert.AreEqual("Ethernet", viewModel.Config.CampusInterfaceAlias);
            Assert.AreEqual(3, viewModel.Config.CampusInterfaceIndex);
            Assert.AreEqual("Wi-Fi", viewModel.Config.HotspotInterfaceAlias);
            Assert.AreEqual(12, viewModel.Config.HotspotInterfaceIndex);
            Assert.AreEqual(15, viewModel.Config.CampusMetric);
            Assert.AreEqual(95, viewModel.Config.HotspotMetric);
            Assert.AreEqual(RouteStoreMode.PersistentStore, viewModel.Config.StoreMode);
            Assert.AreEqual(120, viewModel.Config.DnsRefreshSeconds);
            Assert.AreEqual(42, viewModel.Config.SupervisorIntervalSeconds);
            Assert.IsFalse(viewModel.Config.RestoreOnGatewayChange);
            Assert.IsFalse(viewModel.Config.RestoreOnRouteLoss);
            Assert.HasCount(1, viewModel.Config.Nodes);
            Assert.HasCount(1, viewModel.Nodes);
            Assert.AreSame(viewModel.Config.Nodes[0], viewModel.Nodes[0]);
            Assert.AreEqual("loaded", viewModel.Nodes[0].Name);
            Assert.HasCount(1, viewModel.Config.ManagedRoutes);
            Assert.AreEqual("203.0.113.10/32", viewModel.Config.ManagedRoutes[0].DestinationPrefix);
            Assert.IsNull(viewModel.SelectedNode);
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    private static MainViewModel CreateViewModelWithNode()
    {
        var viewModel = new MainViewModel
        {
            NewNodeName = "node",
            NewNodeHost = "1.1.1.1",
            NewNodePort = "443"
        };

        viewModel.AddNodeCommand.Execute(null);
        return viewModel;
    }
}
