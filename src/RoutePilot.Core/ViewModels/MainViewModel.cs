using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Input;
using RoutePilot.Core.Models;
using RoutePilot.Core.Services;

namespace RoutePilot.Core.ViewModels;

public sealed class MainViewModel : INotifyPropertyChanged
{
    private readonly RelayCommand _removeSelectedNodeCommand;
    private NodeConfig? _selectedNode;

    public RoutePilotConfig Config { get; } = new();
    public ObservableCollection<NodeConfig> Nodes { get; } = new();

    public string NewNodeName { get; set; } = "";
    public string NewNodeHost { get; set; } = "";
    public string NewNodePort { get; set; } = "";
    public string StatusText { get; private set; } = "RoutePilot is ready.";

    public ICommand AddNodeCommand { get; }
    public ICommand RemoveSelectedNodeCommand { get; }

    public NodeConfig? SelectedNode
    {
        get => _selectedNode;
        set
        {
            if (Equals(_selectedNode, value))
            {
                return;
            }

            _selectedNode = value;
            OnPropertyChanged();
            _removeSelectedNodeCommand.RaiseCanExecuteChanged();
        }
    }

    public MainViewModel()
    {
        AddNodeCommand = new RelayCommand(_ => AddNode());
        _removeSelectedNodeCommand = new RelayCommand(_ => RemoveSelectedNode(), _ => SelectedNode is not null);
        RemoveSelectedNodeCommand = _removeSelectedNodeCommand;
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public void SetStatus(string statusText)
    {
        StatusText = statusText;
        OnPropertyChanged(nameof(StatusText));
    }

    public async Task LoadAsync(string configPath)
    {
        var loaded = await ConfigStore.LoadAsync(configPath, CancellationToken.None);
        var loadedNodes = loaded.Nodes ?? [];
        var loadedManagedRoutes = loaded.ManagedRoutes ?? [];

        Config.CampusInterfaceAlias = loaded.CampusInterfaceAlias;
        Config.CampusInterfaceIndex = loaded.CampusInterfaceIndex;
        Config.HotspotInterfaceAlias = loaded.HotspotInterfaceAlias;
        Config.HotspotInterfaceIndex = loaded.HotspotInterfaceIndex;
        Config.CampusMetric = loaded.CampusMetric;
        Config.HotspotMetric = loaded.HotspotMetric;
        Config.StoreMode = loaded.StoreMode;
        Config.DnsRefreshSeconds = loaded.DnsRefreshSeconds;
        Config.SupervisorIntervalSeconds = loaded.SupervisorIntervalSeconds;
        Config.RestoreOnGatewayChange = loaded.RestoreOnGatewayChange;
        Config.RestoreOnRouteLoss = loaded.RestoreOnRouteLoss;
        Config.Nodes.Clear();
        Config.Nodes.AddRange(loadedNodes);
        Nodes.Clear();
        foreach (var node in loadedNodes)
        {
            Nodes.Add(node);
        }

        Config.ManagedRoutes.Clear();
        Config.ManagedRoutes.AddRange(loadedManagedRoutes);
        SelectedNode = null;
        OnPropertyChanged(nameof(Config));
    }

    private void AddNode()
    {
        if (string.IsNullOrWhiteSpace(NewNodeName) || string.IsNullOrWhiteSpace(NewNodeHost))
        {
            SetStatus("Node name and host are required.");
            return;
        }

        int? port = int.TryParse(NewNodePort, out var parsedPort) ? parsedPort : null;
        var node = NodeConfig.Create(NewNodeName.Trim(), NewNodeHost.Trim(), port);
        Nodes.Add(node);
        Config.Nodes.Add(node);
        SetStatus($"Added node {NewNodeName.Trim()}.");
        OnPropertyChanged(nameof(Config));
    }

    private void RemoveSelectedNode()
    {
        if (SelectedNode is null)
        {
            return;
        }

        Nodes.Remove(SelectedNode);
        Config.Nodes.Remove(SelectedNode);
        SelectedNode = null;
        OnPropertyChanged(nameof(Config));
    }

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
}
