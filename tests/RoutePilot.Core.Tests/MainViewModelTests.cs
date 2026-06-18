using System.Collections.Specialized;
using RoutePilot.Core.ViewModels;

namespace RoutePilot.Core.Tests;

[TestClass]
public sealed class MainViewModelTests
{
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
